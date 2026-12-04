use crate::{
    db::s,
    error::{Error, Result},
    model::*,
};
use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction, postgres::PgPoolOptions};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

pub const SCHEMA: &str = include_str!("../schema.sql");

/// A PostgreSQL transaction managed by [`Store`]. When created for a mutation
/// that may alter gate or launch state, committing advances the in-memory gate
/// epoch *after* PostgreSQL commits so concurrent reads of pre-commit state
/// cannot poison the cache under the post-commit epoch.
pub struct Tx {
    inner: Transaction<'static, Postgres>,
    gates_on_commit: Option<std::sync::Arc<crate::gateway::Gateway>>,
}

impl std::ops::Deref for Tx {
    type Target = sqlx::PgConnection;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl std::ops::DerefMut for Tx {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl Tx {
    pub async fn commit(self) -> std::result::Result<(), sqlx::Error> {
        let gates = self.gates_on_commit;
        self.inner.commit().await?;
        if let Some(gateway) = gates {
            gateway.gates.changed();
        }
        Ok(())
    }

    pub async fn rollback(self) -> std::result::Result<(), sqlx::Error> {
        self.inner.rollback().await
    }
}

/// The edges' gateway, as a control process reaches it.
pub struct EdgeGateway {
    pub(crate) base: String,
    pub(crate) client: reqwest::Client,
}

/// What a control-plane process serves.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Serves {
    /// Everything: the management API, the scheduler, the nodes' peer, the
    /// gateway and the run channel. One process, as before.
    #[default]
    All,
    /// The management API, the scheduler and the nodes' peer. Edges serve
    /// the gateway and the run channel.
    Control,
    /// The gateway and the run channel, and the flush of what they hold.
    Edge,
}

/// Keep the admission transaction alive even if the awaiting request is cancelled.
/// Dropping a spawn_blocking handle does not stop its filesystem worker.
pub(crate) async fn guarded_blocking<G, T, F>(guard: G, work: F) -> Result<(G, T)>
where
    G: Send + 'static,
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let result = work();
        (guard, result)
    })
    .await
    .map_err(|_| Error::internal())
}

/// Transactions of a process that wait for the mutation lock at once, of
/// its pool's 16 connections.
pub const LOCK_WAITERS: usize = 4;

/// Connections a process's pool holds, unless told otherwise
/// (`--database-connections`). An edge does a few reads for each request
/// it has not seen the host name of: one taking thousands of requests to
/// thousands of apps at once may want more.
pub const CONNECTIONS: u32 = 16;

/// How long a transaction waits for its turn to wait for the lock: as long
/// as it would wait for the lock itself (`lock_timeout`).
pub const LOCK_TURN_WAIT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct Store {
    pub pool: PgPool,
    /// Transactions of this process waiting for the mutation lock, at most
    /// [`LOCK_WAITERS`] at once: each waits on one of the pool's
    /// connections, and those left are for the work that takes no lock.
    lock_waiters: std::sync::Arc<tokio::sync::Semaphore>,
    pub(crate) state: PathBuf,
    /// The master encryption key's cipher: tenants' secrets. An edge has
    /// none ([`Store::edge_from_pool`]).
    cipher: Option<fernet::Fernet>,
    /// Dedicated HKDF-derived cipher for opaque app-log pagination cursors.
    log_cursor_cipher: Option<fernet::Fernet>,
    /// For run-channel credentials alone, under a key of its own: nothing
    /// encrypted with `cipher`, a tenant's secret among it, is one.
    pub(crate) channel_cipher: fernet::Fernet,
    pub(crate) encryption_key_id: String,
    pub(crate) external_network:
        Option<std::sync::Arc<crate::external_endpoints::ExternalNetworkPolicy>>,
    pub(crate) public_egress: Option<std::sync::Arc<crate::public_egress::PublicEgress>>,
    pub(crate) orphan_upload_scan: std::sync::Arc<std::sync::Mutex<crate::orphan_uploads::Scan>>,
    pub(crate) background: std::sync::Arc<crate::supervision::Monitor>,
    pub(crate) pickup: std::sync::Arc<crate::pickup::Pickup>,
    pub(crate) run_channel: Option<std::sync::Arc<crate::run_channel::RunChannel>>,
    /// Where a control process reaches the edges' gateway, for a sample
    /// request an operator or a key asks of an app.
    pub(crate) edge_gateway: Option<std::sync::Arc<EdgeGateway>>,
    /// How an edge passes requests of another's apps to it.
    pub(crate) forwarder: Option<std::sync::Arc<crate::forward::Forwarder>>,
    /// Requests for HTTP apps, between the gateway and the run channel.
    pub exchange: std::sync::Arc<crate::http_exchange::Exchange>,
    /// The WebSocket connections the gateway holds for apps.
    pub sockets: std::sync::Arc<crate::websocket::Sockets>,
    /// How many requests each workspace was admitted lately.
    pub http_rates: std::sync::Arc<crate::ingress::Rates>,
    /// One heartbeat of each node at a time.
    pub node_turns: std::sync::Arc<crate::nodes::NodeTurns>,
    /// Mutating management requests admitted for each workspace.
    pub api_rates: std::sync::Arc<crate::ingress::Rates>,
    /// Whose each gateway host name is, for refusing without a transaction.
    pub ingress_hosts: std::sync::Arc<crate::ingress::Hosts>,
    /// What the gateway holds in memory until its next flush.
    pub gateway: std::sync::Arc<crate::gateway::Gateway>,
    /// What this process serves.
    pub serves: Serves,
    /// Whether the scheduler failed a pass, and since when it has passed
    /// again: sessions are not taken for dead until it has for as long as
    /// one may go unflushed ([`crate::gateway::SESSION_DEAD`]). `None` when
    /// nothing failed.
    pub(crate) recovering: std::sync::Arc<std::sync::Mutex<Option<Option<std::time::Instant>>>>,
    /// What this process has done, counted.
    pub load: std::sync::Arc<crate::load::Load>,
}

fn private_directory(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(Error::invalid(
            "state directories must not be symbolic links",
        ));
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}
fn private_file(path: &Path, content: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::File::open(path.parent().ok_or_else(Error::internal)?)?.sync_all()?;
    Ok(())
}
pub(crate) fn token(prefix: &str) -> Result<String> {
    let mut entropy = [0u8; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut entropy)?;
    Ok(format!(
        "{prefix}{}",
        entropy
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ))
}
/// Which page of a list is asked for: the `limit` newest, or the `limit`
/// next after the cursor a page before gave as its `next`.
#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListPage {
    pub before: Option<String>,
    pub limit: Option<i64>,
}
impl ListPage {
    /// As many as a list held before it was paged: for the control plane's
    /// own reads, which are not the API's.
    pub(crate) fn whole() -> Self {
        Self {
            before: None,
            limit: Some(1000),
        }
    }
    /// The page, if it asks for no more than the API gives at once.
    pub fn at_most(self, most: i64) -> Result<Self> {
        if self.limit.is_some_and(|limit| !(1..=most).contains(&limit)) {
            return Err(Error::invalid("page limit must be between 1 and 100"));
        }
        Ok(self)
    }
    /// The cursor and the limit, once they are known to be ones. A cursor
    /// is the id of the last thing a page showed. That is not said to a
    /// caller, who passes back what it was given.
    pub(crate) fn bounds(&self, most: i64) -> Result<(Option<&str>, i64)> {
        let limit = self.limit.unwrap_or(100);
        if !(1..=most).contains(&limit) {
            return Err(Error::invalid("page limit must be between 1 and 100"));
        }
        if let Some(before) = &self.before
            && identity(before).is_err()
        {
            return Err(Error::invalid("invalid page cursor"));
        }
        Ok((self.before.as_deref(), limit))
    }
    /// `{items, next}` of rows read one past the limit: `next` is the
    /// cursor to the page after this one, or null when there is none.
    pub(crate) fn page(mut items: Vec<Value>, limit: i64) -> Value {
        let more = items.len() > limit as usize;
        items.truncate(limit as usize);
        let next = match (more, items.last()) {
            (true, Some(last)) => last["id"].clone(),
            _ => Value::Null,
        };
        json!({"items":items,"next":next})
    }
}
/// Newest first, and after a cursor: for a list of rows `r` of `table`.
/// `$b` is the cursor's parameter, scoped by `scope` (referencing alias `c`)
/// so foreign or deleted rows cannot act as existence/timestamp oracles.
fn after_cursor(table: &str, b: usize, scope: &str) -> String {
    format!(
        "(${b}::text IS NULL OR (r.created,r.id)<(SELECT c.created,c.id FROM {table} c WHERE c.id=${b} AND {scope}))"
    )
}

/// A workspace `t` as the API shows it to the operator: what it is called,
/// what it may use, how it stands, and the revisions the operator's own
/// changes expect. Not a column more: a column added to the table is not
/// thereby added to the API.
pub(crate) const WORKSPACE: &str = "jsonb_build_object('id',t.id,'name',t.name,'cpu_percent',t.cpu_percent,'memory_mib',t.memory_mib,'storage_bytes',t.storage_bytes,'instances',t.instances,'transfer_bytes',t.transfer_bytes,'default_app_size',t.default_app_size,'http_concurrent_requests',t.http_concurrent_requests,'http_requests_per_minute',t.http_requests_per_minute,'lifecycle_state',t.lifecycle_state,'lifecycle_revision',t.lifecycle_revision,'lifecycle_reason',t.lifecycle_reason,'allowance_revision',t.allowance_revision,'created',t.created)";
/// A project `p`: its name as it was given, and the slug made of it.
pub(crate) const PROJECT: &str = "jsonb_build_object('id',p.id,'tenant_id',p.tenant_id,'name',p.display_name,'slug',p.slug,'is_default',p.is_default,'created',p.created)";
/// An artifact `a`.
pub(crate) const ARTIFACT: &str = "jsonb_build_object('id',a.id,'tenant_id',a.tenant_id,'project_id',a.project_id,'digest',a.digest,'size',a.size,'created',a.created,'last_uploaded_at',a.last_uploaded_at)";

/// The same of a row called `r`, as the list of a project's things has it.
const ARTIFACT_OF_R: &str = "jsonb_build_object('id',r.id,'tenant_id',r.tenant_id,'project_id',r.project_id,'digest',r.digest,'size',r.size,'created',r.created,'last_uploaded_at',r.last_uploaded_at)";

/// An operation `o` as the API shows it. Stopping an execution that is a
/// run's is shown as what was asked for: cancelling that run.
pub(crate) const OPERATION: &str = "jsonb_build_object('id',o.id,'kind',CASE WHEN cancelled.id IS NULL THEN o.kind ELSE 'cancel-run' END,'resource_id',COALESCE(cancelled.id,o.resource_id),'state',o.state,'error',o.error,'created',o.created,'updated',o.updated)";
/// The run an operation `o` cancels, where it is one that does.
pub(crate) const OPERATION_RUN: &str = "LEFT JOIN LATERAL (SELECT r.id FROM app_runs r WHERE o.kind='stop' AND r.execution_id=o.resource_id LIMIT 1) cancelled ON true";

/// The most rows of each kind a workspace may have: projects, secrets, apps,
/// and credentials (API keys among them) that still open anything.
pub(crate) const MAX_PROJECTS: i64 = 256;
pub(crate) const MAX_SECRETS: i64 = 4096;
pub(crate) const MAX_APPS: i64 = 4096;
pub(crate) const MAX_CREDENTIALS: i64 = 1024;

/// A cipher for one `purpose`, under a key derived from the encryption key
/// `key`: what it encrypts is nothing to the encryption key's own cipher or
/// to another purpose's, and the reverse.
pub(crate) fn purpose_cipher(key: &str, purpose: &str) -> Result<fernet::Fernet> {
    fernet::Fernet::new(&purpose_key(key, purpose)?)
        .ok_or_else(|| Error::invalid("invalid encryption key"))
}

/// Overwrites `bytes` with zeroes using volatile writes and a compiler fence
/// so the compiler cannot elide clearing secret key material or plaintext.
pub(crate) fn zeroize(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a byte.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Reads a private secret/key file safely: refuses symlinks (`O_NOFOLLOW`),
/// non-regular files (FIFOs/sockets/devices, opened with `O_NONBLOCK`), files
/// readable by group/other (`mode & 0o077 != 0`), files not owned by the
/// current effective UID, and files exceeding `max_bytes`.
pub(crate) fn read_private_file(
    path: &Path,
    max_bytes: u64,
    invalid_msg: &'static str,
) -> Result<Vec<u8>> {
    use std::os::unix::fs::MetadataExt;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(Error::invalid(invalid_msg));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        zeroize(&mut bytes);
        return Err(Error::invalid(invalid_msg));
    }
    Ok(bytes)
}

/// The key derived from the encryption key `key` for one `purpose`.
fn purpose_key(key: &str, purpose: &str) -> Result<String> {
    use base64::Engine;
    let invalid = || Error::invalid("invalid encryption key");
    let engine = base64::engine::general_purpose::URL_SAFE;
    let mut secret = engine.decode(key.trim()).map_err(|_| invalid())?;
    let mut derived = [0u8; 32];
    let expand = hkdf::Hkdf::<sha2::Sha256>::new(Some(b"fenders-purpose-key-v1"), &secret)
        .expand(purpose.as_bytes(), &mut derived);
    zeroize(&mut secret);
    expand.map_err(|_| invalid())?;
    let key = engine.encode(derived);
    zeroize(&mut derived);
    Ok(key)
}

/// What an edge is given of the control plane's encryption key: the key
/// of the run channel's credentials, derived from it, and which key that
/// is, for the database to be known as the one it is for. Not the key: an
/// edge serves no tenant's secret.
pub fn write_edge_key(control_state: &Path, output: &Path) -> Result<Value> {
    let key = crate::key_rotation::read_key(&control_state.join("encryption.key"))?;
    let edge = json!({
        "key_id": digest(&key),
        "run_channel_key": purpose_key(&key, crate::run_channel::PURPOSE)?,
    });
    private_file(output, edge.to_string().as_bytes())?;
    Ok(json!({"edge_key_file": output, "key_id": edge["key_id"]}))
}

impl Store {
    pub async fn connect(dsn: &str, state: &Path) -> Result<Self> {
        Self::connect_with(dsn, state, CONNECTIONS).await
    }
    /// As [`Self::connect`], with a pool of `connections`.
    pub async fn connect_with(dsn: &str, state: &Path, connections: u32) -> Result<Self> {
        crate::db::database_url(dsn)?;
        let pool = PgPoolOptions::new()
            .max_connections(connections)
            .acquire_timeout(Duration::from_secs(5))
            .connect(dsn)
            .await?;
        Self::from_pool(pool, state)
    }
    pub fn from_pool(pool: PgPool, state: &Path) -> Result<Self> {
        private_directory(state)?;
        private_directory(&state.join("blobs"))?;
        let key = state.join("encryption.key");
        if !key.try_exists()? {
            match private_file(&key, fernet::Fernet::generate_key().as_bytes()) {
                Ok(()) => (),
                Err(e) if !key.try_exists()? => return Err(e),
                Err(_) => (),
            }
        }
        let key = crate::key_rotation::read_key(&key)?;
        let cipher =
            fernet::Fernet::new(&key).ok_or_else(|| Error::invalid("invalid encryption key"))?;
        let log_cursor_cipher = purpose_cipher(&key, crate::app_logs::CURSOR_PURPOSE)?;
        Self::assemble(
            pool,
            state,
            Some(cipher),
            Some(log_cursor_cipher),
            purpose_cipher(&key, crate::run_channel::PURPOSE)?,
            digest(&key),
        )
    }
    /// A store for an edge: no master key, only what `fenders-keys edge`
    /// derived of it (`STATE/edge.key`). It serves the gateway and the run
    /// channel, and refuses what needs a tenant's secret.
    pub fn edge_from_pool(pool: PgPool, state: &Path) -> Result<Self> {
        private_directory(state)?;
        let file = state.join("edge.key");
        let mut raw = read_private_file(
            &file,
            4096,
            "edge key file must be a private owned regular file",
        )?;
        let edge: Value =
            serde_json::from_slice(&raw).map_err(|_| Error::invalid("invalid edge key file"))?;
        zeroize(&mut raw);
        let (Some(key_id), Some(channel)) =
            (edge["key_id"].as_str(), edge["run_channel_key"].as_str())
        else {
            return Err(Error::invalid("invalid edge key file"));
        };
        let channel =
            fernet::Fernet::new(channel).ok_or_else(|| Error::invalid("invalid edge key file"))?;
        Self::assemble(pool, state, None, None, channel, key_id.to_owned())
            .map(|store| store.serving(Serves::Edge))
    }
    pub async fn connect_edge(dsn: &str, state: &Path) -> Result<Self> {
        Self::connect_edge_with(dsn, state, CONNECTIONS).await
    }
    /// As [`Self::connect_edge`], with a pool of `connections`.
    pub async fn connect_edge_with(dsn: &str, state: &Path, connections: u32) -> Result<Self> {
        crate::db::database_url(dsn)?;
        let pool = PgPoolOptions::new()
            .max_connections(connections)
            .acquire_timeout(Duration::from_secs(5))
            .connect(dsn)
            .await?;
        Self::edge_from_pool(pool, state)
    }
    fn assemble(
        pool: PgPool,
        state: &Path,
        cipher: Option<fernet::Fernet>,
        log_cursor_cipher: Option<fernet::Fernet>,
        channel_cipher: fernet::Fernet,
        encryption_key_id: String,
    ) -> Result<Self> {
        Ok(Self {
            pool,
            lock_waiters: std::sync::Arc::new(tokio::sync::Semaphore::new(LOCK_WAITERS)),
            state: state.canonicalize()?,
            cipher,
            log_cursor_cipher,
            channel_cipher,
            encryption_key_id,
            public_egress: None,
            external_network: None,
            orphan_upload_scan: Default::default(),
            background: Default::default(),
            pickup: Default::default(),
            run_channel: None,
            edge_gateway: None,
            forwarder: None,
            exchange: Default::default(),
            http_rates: Default::default(),
            ingress_hosts: Default::default(),
            gateway: Default::default(),
            serves: Serves::All,
            recovering: Default::default(),
            load: Default::default(),
            api_rates: Default::default(),
            node_turns: Default::default(),
            sockets: Default::default(),
        })
    }

    pub async fn transaction(&self, mutate: bool, recovery: bool) -> Result<Tx> {
        self.begin_transaction(mutate, recovery, false, true).await
    }
    /// A transaction under the mutation lock that changes nothing the
    /// gateway's gates hold ([`crate::gate`]): the gateway's own, which
    /// admits, settles and flushes. Every other one that takes the lock may
    /// have changed whether an app serves, and makes what the gates hold
    /// be read again.
    pub(crate) async fn gateway_transaction(&self) -> Result<Tx> {
        self.begin_transaction(true, false, false, false).await
    }
    /// A transaction under the mutation lock that changes what the gates
    /// hold only now and then, and often: a heartbeat, a scheduler pass. It
    /// does not move the epoch when it begins; [`Self::commit_watched`]
    /// moves it after it commits, if a trigger said it changed any of it
    /// (`sql/gate_changes.sql`).
    pub(crate) async fn watched_transaction(&self) -> Result<Tx> {
        // Heartbeats and scheduler passes are few, and what keeps every
        // run and app moving: they do not wait for a turn behind requests.
        self.begin_with(true, false, false, false, true).await
    }
    /// The gateway's flush: under the lock, without waiting for a turn
    /// behind requests, as what it writes (what the exchange sees, which
    /// apps serve) is what they wait for.
    pub(crate) async fn flush_transaction(&self) -> Result<Tx> {
        self.begin_with(true, false, false, false, true).await
    }
    /// Commits a [`Self::watched_transaction`], and moves the epoch if it
    /// changed what the gates hold.
    pub(crate) async fn commit_watched(&self, mut tx: Tx) -> Result<()> {
        let changed: bool = sqlx::query_scalar(
            "SELECT COALESCE(current_setting('fenders.gates_changed',true),'')='1'",
        )
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        if changed {
            self.gateway.gates.changed();
        }
        Ok(())
    }
    /// Whether this control plane can serve: it reaches its database, the
    /// database is the one its encryption key is for, and it is not held
    /// after a restore, when no change is admitted.
    pub async fn ready(&self) -> bool {
        let Ok(mut tx) = self.transaction(false, false).await else {
            return false;
        };
        sqlx::query_scalar::<_, bool>("SELECT NOT active FROM recovery_barrier WHERE singleton")
            .fetch_one(&mut *tx)
            .await
            .unwrap_or(false)
    }
    /// The master key's cipher, which an edge does not have.
    pub(crate) fn cipher(&self) -> Result<&fernet::Fernet> {
        self.cipher.as_ref().ok_or_else(|| {
            Error::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "this process holds no encryption key: ask the control plane",
            )
        })
    }
    /// The HKDF-derived cipher for opaque app-log pagination cursors.
    pub(crate) fn log_cursor_cipher(&self) -> Result<&fernet::Fernet> {
        self.log_cursor_cipher.as_ref().ok_or_else(|| {
            Error::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "this process holds no encryption key: ask the control plane",
            )
        })
    }
    /// Whether the database's schema is the one this binary was built for,
    /// for a process that does not migrate it: an edge.
    pub async fn check_schema(&self) -> Result<()> {
        let mut tx = self.transaction(false, false).await?;
        crate::schema_migrations::verify(&mut tx).await
    }
    /// The edges' gateway, `https://host[:port]`, verified against
    /// `ca_pem`: where a control process sends a sample request.
    pub fn with_edge_gateway(mut self, endpoint: &str, ca_pem: &[u8]) -> Result<Self> {
        url::Url::parse(endpoint)
            .ok()
            .filter(|url| {
                url.scheme() == "https"
                    && url.host_str().is_some()
                    && matches!(url.path(), "" | "/")
            })
            .ok_or_else(|| Error::invalid("gateway endpoint must be https://host[:port]"))?;
        let ca = reqwest::Certificate::from_pem(ca_pem)
            .map_err(|_| Error::invalid("invalid gateway CA"))?;
        let client = reqwest::Client::builder()
            .add_root_certificate(ca)
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|_| Error::internal())?;
        self.edge_gateway = Some(std::sync::Arc::new(EdgeGateway {
            base: endpoint.trim_end_matches('/').to_owned(),
            client,
        }));
        Ok(self)
    }
    /// How long an edge serves from what it knows while the database
    /// cannot be reached (E11). Set before the store is shared.
    pub fn with_outage_bound(mut self, bound: Duration) -> Self {
        if let Some(gateway) = std::sync::Arc::get_mut(&mut self.gateway) {
            gateway.outage = crate::outage::Outage::new(bound);
        }
        self
    }
    /// How long a flush may take, instead of [`crate::outage::FLUSH_WITHIN`]:
    /// for tests.
    pub fn with_flush_within(mut self, within: Duration) -> Self {
        if let Some(gateway) = std::sync::Arc::get_mut(&mut self.gateway) {
            gateway.flush_within = within;
        }
        self
    }
    /// Requests of apps other edges own are passed to them with `forwarder`.
    pub fn with_forwarder(mut self, forwarder: crate::forward::Forwarder) -> Self {
        self.forwarder = Some(std::sync::Arc::new(forwarder));
        self
    }
    /// The edge that owns the app of `hostname`, when it is not this one:
    /// what is known of the host name, or, for an app that does not serve,
    /// what the database says.
    pub(crate) async fn foreign_owner(&self, hostname: &str) -> Result<Option<String>> {
        if self.gateway.edge.is_none() {
            return Ok(None);
        }
        let epoch = self.gateway.gates.epoch();
        let stale_owner = || {
            self.gateway
                .gates
                .stale(hostname)
                .and_then(|gate| gate.owner)
                .or_else(|| {
                    self.gateway
                        .owners
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(hostname)
                        .and_then(|(owner, _, _)| owner.clone())
                })
        };
        let outage = &self.gateway.outage;
        let owner = match self.gateway.gates.look(hostname) {
            crate::gate::Look::Warm(gate) => gate.owner,
            _ if outage.down_for().is_some() => {
                if outage.serving_stale() {
                    stale_owner()
                } else {
                    return Err(Error::database_unavailable());
                }
            }
            _ => {
                // What was read is believed as a gate is: for as long as it
                // is fresh, and the gates' epoch has not moved, as a change
                // of owner moves it (`app_edges`' trigger).
                let known = self
                    .gateway
                    .owners
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(hostname)
                    .filter(|(_, read, at)| *at == epoch && read.elapsed() < crate::gate::FRESH)
                    .map(|(owner, _, _)| owner.clone());
                match known {
                    Some(owner) => owner,
                    None => {
                        let fetched = crate::outage::within(crate::outage::READ_WITHIN, async {
                            let mut tx = self.transaction(false, false).await?;
                            let owner = crate::db::optional(
                                &mut tx,
                                "SELECT x.edge_id FROM app_http h JOIN app_edges x ON x.app_id=h.app_id WHERE h.hostname=$1",
                                crate::args![hostname],
                            )
                            .await?
                            .and_then(|row| row["edge_id"].as_str().map(str::to_owned));
                            Ok(owner)
                        })
                        .await;
                        match fetched {
                            Ok(owner) => {
                                let mut owners = self
                                    .gateway
                                    .owners
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner());
                                // Bounded: a flood of made-up names forgets the rest.
                                if owners.len() >= 65536 {
                                    owners.clear();
                                }
                                owners.insert(
                                    hostname.to_owned(),
                                    (owner.clone(), std::time::Instant::now(), epoch),
                                );
                                owner
                            }
                            Err(error) => {
                                self.confirm_outage(&error).await;
                                if outage.serving_stale() {
                                    stale_owner()
                                } else {
                                    return Err(error);
                                }
                            }
                        }
                    }
                }
            }
        };
        Ok(owner.filter(|owner| !self.owns(Some(owner))))
    }
    /// This process serves as the registered edge `edge`. Set before the
    /// store is shared.
    pub fn as_edge(mut self, edge: String) -> Self {
        if let Some(gateway) = std::sync::Arc::get_mut(&mut self.gateway) {
            gateway.edge = Some(edge);
        }
        self
    }
    /// Whether this process serves the app that `owner` owns: an edge with
    /// no name owns every app, and an app no edge owns yet is served by any.
    pub(crate) fn owns(&self, owner: Option<&str>) -> bool {
        match (&self.gateway.edge, owner) {
            (Some(mine), Some(owner)) => mine == owner,
            _ => true,
        }
    }
    pub fn serving(mut self, serves: Serves) -> Self {
        self.serves = serves;
        self
    }
    /// What the request exchange shows of HTTP runs, for the reconciler:
    /// this process's own, or, in a control process, what the edges last
    /// wrote of theirs.
    pub(crate) async fn observed(&self, tx: &mut Tx) -> Result<crate::observed::Observed> {
        if self.serves != Serves::Control {
            return Ok(self.exchange.observe());
        }
        let rows = crate::db::rows(tx,&format!("SELECT o.key,o.kind,o.ready,o.busy,o.idle_ms,o.waiting_ms,o.saturated_ms,GREATEST(0,extract(epoch FROM clock_timestamp()-o.observed_at)*1000)::bigint AS age_ms FROM gateway_observations o JOIN gateway_sessions s ON s.id=o.session_id WHERE s.seen>clock_timestamp()-interval '{}'",crate::gateway::SESSION_DEAD),crate::args![]).await?;
        Ok(crate::observed::Observed::from_rows(&rows))
    }
    pub fn background_monitor(&self) -> std::sync::Arc<crate::supervision::Monitor> {
        self.background.clone()
    }
    pub fn background_status(&self, p: &Principal) -> Result<Value> {
        p.operator()?;
        let mut status = self.background.snapshot()?;
        if let (Some(status), Value::Object(load)) = (status.as_object_mut(), self.load.snapshot())
        {
            status.extend(load);
            status["gateway"]["records_dropped"] = json!(self.gateway.dropped());
            status["gateway"]["in_flight"] = json!(self.gateway.gates.in_flight_total());
            let down = self.gateway.outage.down_for();
            status["database"]["reachable"] = json!(down.is_none());
            status["database"]["unreachable_ms"] = json!(down.map(|d| d.as_millis() as u64));
            status["gateway"]["serving_from_memory"] = json!(self.gateway.outage.serving_stale());
        }
        Ok(status)
    }
    pub(crate) async fn snapshot(&self) -> Result<Tx> {
        self.begin_transaction(false, false, true, false).await
    }
    async fn begin_transaction(
        &self,
        mutate: bool,
        recovery: bool,
        snapshot: bool,
        changes_gates: bool,
    ) -> Result<Tx> {
        self.begin_with(mutate, recovery, snapshot, changes_gates, false)
            .await
    }
    async fn begin_with(
        &self,
        mutate: bool,
        recovery: bool,
        snapshot: bool,
        changes_gates: bool,
        priority: bool,
    ) -> Result<Tx> {
        // A transaction that is to wait for the lock waits first, without a
        // connection, for its turn to: a burst of them would otherwise hold
        // every connection while they wait, and a read that takes no lock
        // would wait for one long enough to take the database for gone.
        // A request waits for a turn no longer than it would for the lock.
        let turn = if mutate && !priority {
            let waiting = self.lock_waiters.clone().acquire_owned();
            Some(
                tokio::time::timeout(LOCK_TURN_WAIT, waiting)
                    .await
                    .map_err(|_| {
                        Error::new(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "the control plane is busy; try again",
                        )
                        .coded("busy")
                    })?
                    .map_err(|_| Error::internal())?,
            )
        } else {
            None
        };
        let mut tx = self.pool.begin().await?;
        if snapshot {
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("SET LOCAL statement_timeout = '10s'")
            .execute(&mut *tx)
            .await?;
        sqlx::query("SET LOCAL lock_timeout = '5s'")
            .execute(&mut *tx)
            .await?;
        if mutate {
            let asked = std::time::Instant::now();
            sqlx::query("SELECT pg_advisory_xact_lock(184923781), set_config('fenders.mutation','true',true)")
                .execute(&mut *tx)
                .await?;
            self.load.locked(asked.elapsed());
            drop(turn);
        }
        if !recovery {
            let barrier: Value =
                sqlx::query_scalar("SELECT to_jsonb(b) FROM recovery_barrier b WHERE singleton")
                    .fetch_one(&mut *tx)
                    .await?;
            crate::key_rotation::check_identity(&barrier, &self.encryption_key_id)?;
            if mutate && barrier["active"] == true {
                return Err(Error::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "restored control plane awaits external-resource fencing and operator activation",
                ));
            }
        }
        Ok(Tx {
            inner: tx,
            gates_on_commit: (mutate && changes_gates).then(|| self.gateway.clone()),
        })
    }
    pub async fn migrate(&self) -> Result<()> {
        let mut tx = self.transaction(true, true).await?;
        let initialized: bool =
            sqlx::query_scalar("SELECT to_regclass('platform_format') IS NOT NULL")
                .fetch_one(&mut *tx)
                .await?;
        if initialized {
            let format: String =
                sqlx::query_scalar("SELECT format FROM platform_format WHERE singleton")
                    .fetch_one(&mut *tx)
                    .await?;
            if format != "wasm-only-v1" {
                return Err(Error::invalid("unsupported platform database format"));
            }
        } else {
            let legacy: bool =
                sqlx::query_scalar("SELECT to_regclass('schema_version') IS NOT NULL")
                    .fetch_one(&mut *tx)
                    .await?;
            if legacy {
                return Err(Error::invalid(
                    "managed-service databases are not supported; configure a fresh database and state directory for the WASM-only MVP",
                ));
            }
            sqlx::raw_sql(SCHEMA).execute(&mut *tx).await?;
        }
        crate::schema_migrations::apply(&mut tx).await?;
        // Secrets stored before their ciphertexts named their rows.
        crate::secret_binding::bind_stored(&mut tx, self.cipher()?).await?;
        let unbound: bool = sqlx::query_scalar(
            "SELECT encryption_key_id IS NULL FROM recovery_barrier WHERE singleton",
        )
        .fetch_one(&mut *tx)
        .await?;
        if unbound {
            crate::key_rotation::validate_or_reencrypt(&mut tx.inner, self.cipher()?, None).await?;
        }
        sqlx::query("UPDATE recovery_barrier SET encryption_key_id=$1 WHERE singleton AND encryption_key_id IS NULL")
            .bind(&self.encryption_key_id).execute(&mut *tx).await?;
        let barrier: Value =
            sqlx::query_scalar("SELECT to_jsonb(b) FROM recovery_barrier b WHERE singleton")
                .fetch_one(&mut *tx)
                .await?;
        crate::key_rotation::check_identity(&barrier, &self.encryption_key_id)?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn bootstrap(&self) -> Result<PathBuf> {
        let mut tx = self.transaction(true, true).await?;
        let path = self.state.join("operator.token");
        if !path.try_exists()? {
            private_file(&path, token("fnd_op_")?.as_bytes())?;
        }
        let mut raw = read_private_file(
            &path,
            512,
            "operator credential file must be a private owned regular file",
        )?;
        let credential = std::str::from_utf8(&raw)
            .map_err(|_| Error::invalid("invalid operator credential file"))?
            .trim()
            .to_owned();
        zeroize(&mut raw);
        if !credential.starts_with("fnd_op_") || credential.len() > 256 {
            return Err(Error::invalid("invalid operator credential file"));
        }
        // The file is the operator credential: it is valid for as long as it
        // is the file's, not for thirty days from the first start (after
        // which nothing could issue or renew a tenant's credentials). One
        // that was revoked, as a restore revokes every credential, stays so.
        sqlx::query("INSERT INTO credentials (id,token_hash,name,role,expires) VALUES ($1,$2,'bootstrap','operator','infinity') ON CONFLICT (token_hash) DO UPDATE SET expires='infinity' WHERE NOT credentials.revoked")
            .bind(uid()).bind(digest(&credential)).execute(&mut *tx).await?;
        // And only it: a credential the file held before is revoked, so that
        // replacing the file and starting again is how one that leaked ends.
        sqlx::query("UPDATE credentials SET revoked=true WHERE role='operator' AND name='bootstrap' AND token_hash<>$1 AND NOT revoked")
            .bind(digest(&credential)).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(path)
    }
    /// Whether the credential `p` was made from still stands, as it stood:
    /// not revoked or expired, with the scope and permissions it had. Asked
    /// in the transaction that acts for it, and before a change, whether its
    /// workspace may still be changed.
    pub(crate) async fn live_principal(tx: &mut Tx, p: &Principal) -> Result<()> {
        let valid: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM credentials WHERE id=$1 AND NOT revoked AND expires>now() AND role=$2 AND tenant_id IS NOT DISTINCT FROM $3 AND project_id IS NOT DISTINCT FROM $4 AND api_permissions IS NOT DISTINCT FROM $5)",
        )
        .bind(&p.id)
        .bind(p.role.as_str())
        .bind(&p.tenant_id)
        .bind(&p.project_id)
        .bind(
            p.api_permissions
                .as_ref()
                .map(|permissions| serde_json::json!(permissions)),
        )
        .fetch_one(&mut **tx)
        .await?;
        if !valid {
            return Err(Error::unauthorized());
        }
        if let Some(tenant) = &p.tenant_id {
            let writing: bool = sqlx::query_scalar(
                "SELECT COALESCE(current_setting('fenders.mutation',true),'')='true'",
            )
            .fetch_one(&mut **tx)
            .await?;
            if writing {
                Self::require_workspace_active(tx, tenant).await?;
            }
        }
        Ok(())
    }
    pub async fn authenticate(&self, token: &str) -> Result<Principal> {
        if token.is_empty() || token.len() > 256 {
            return Err(Error::unauthorized());
        }
        let mut tx = self.transaction(false, false).await?;
        let row = sqlx::query_scalar::<_, Value>("SELECT jsonb_build_object('id',id,'role',role,'tenant_id',tenant_id,'project_id',project_id,'api_permissions',api_permissions,'label',label) FROM credentials WHERE token_hash=$1 AND NOT revoked AND expires>now()")
            .bind(digest(token)).fetch_optional(&mut *tx).await?.ok_or_else(Error::unauthorized)?;
        // Metadata only; never persist or log the bearer value. Throttle writes.
        sqlx::query("UPDATE credentials SET last_used=now() WHERE id=$1 AND api_permissions IS NOT NULL AND (last_used IS NULL OR last_used<now()-interval '1 minute')")
            .bind(row["id"].as_str()).execute(&mut *tx).await?;
        tx.commit().await?;
        serde_json::from_value(row).map_err(|_| Error::internal())
    }
    pub(crate) async fn audit(
        tx: &mut Tx,
        actor: &Principal,
        action: &str,
        resource: &str,
        tenant: &str,
        detail: Value,
    ) -> Result<()> {
        sqlx::query(
            // With the label of the key that did it, where a key did.
            // And with the project it was done in, where it was done in one.
            "INSERT INTO audit (tenant_id,actor,action,resource_id,detail,actor_label,project_id) VALUES ($1,$2,$3,$4,$5,(SELECT label FROM credentials WHERE id=$2),NULLIF(current_setting('fenders.project',true),''))",
        )
        .bind(tenant)
        .bind(&actor.id)
        .bind(action)
        .bind(resource)
        .bind(detail)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }
    pub(crate) async fn project(
        tx: &mut Tx,
        p: &Principal,
        tenant: &str,
        project: &str,
        write: bool,
    ) -> Result<()> {
        Self::live_principal(tx, p).await?;
        p.scope(tenant, Some(project), write, false)?;
        if write {
            Self::require_workspace_active(tx, tenant).await?;
        }
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM projects p JOIN tenants t ON t.id=p.tenant_id WHERE p.tenant_id=$1 AND p.id=$2 AND NOT p.deleted AND t.deleted_at IS NULL)",
        )
        .bind(tenant)
        .bind(project)
        .fetch_one(&mut **tx)
        .await?;
        if !exists {
            return Err(Error::missing());
        }
        // What this transaction goes on to record, it records of this
        // project: the audit trail of a project is what was done in it.
        sqlx::query("SELECT set_config('fenders.project',$1,true)")
            .bind(project)
            .execute(&mut **tx)
            .await?;
        Ok(())
    }
    /// Every workspace, for the control plane's own reads.
    pub async fn tenants(&self, p: &Principal) -> Result<Value> {
        Ok(self.workspaces(p, ListPage::whole()).await?["items"].take())
    }
    /// One workspace: any to the operator, and a key its own.
    pub async fn workspace(&self, p: &Principal, tenant: &str) -> Result<Value> {
        p.scope(tenant, p.project_id.as_deref(), false, false)?;
        let mut tx = self.transaction(false, false).await?;
        Self::live_principal(&mut tx, p).await?;
        sqlx::query_scalar::<_, Value>(&format!("SELECT CASE WHEN $1 THEN {WORKSPACE} ELSE {WORKSPACE}-ARRAY['lifecycle_reason','lifecycle_revision','allowance_revision'] END FROM tenants t WHERE t.id=$2 AND t.deleted_at IS NULL"))
            .bind(p.role == Role::Operator)
            .bind(tenant)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(Error::missing)
    }
    /// A page of the workspaces a credential may see: all of them to the
    /// operator, and a key its own.
    pub async fn workspaces(&self, p: &Principal, page: ListPage) -> Result<Value> {
        let (before, limit) = page.bounds(1000)?;
        let mut tx = self.transaction(false, false).await?;
        Self::live_principal(&mut tx, p).await?;
        let rows = sqlx::query_scalar::<_, Value>(
            // A workspace's own credentials see its plan and its state, not
            // what the operator wrote of it for itself: the reason it gave
            // for a suspension, and the revisions of its own edits.
            &format!("SELECT CASE WHEN $1 THEN {WORKSPACE} ELSE {WORKSPACE}-ARRAY['lifecycle_reason','lifecycle_revision','allowance_revision'] END FROM tenants t WHERE ($1 OR t.id=$2) AND t.deleted_at IS NULL AND ($3::text IS NULL OR (t.created,t.id)<(SELECT c.created,c.id FROM tenants c WHERE c.id=$3 AND ($1 OR c.id=$2) AND c.deleted_at IS NULL)) ORDER BY t.created DESC,t.id DESC LIMIT $4"),
        )
        .bind(p.role == Role::Operator)
        .bind(&p.tenant_id)
        .bind(before)
        .bind(limit + 1)
        .fetch_all(&mut *tx)
        .await?;
        Ok(ListPage::page(rows, limit))
    }
    pub async fn create_tenant(&self, p: &Principal, value: CreateTenant) -> Result<Value> {
        self.create_tenant_keyed(p, value, None).await
    }
    /// With a key, a retry is answered with the tenant the first call made
    /// and makes no second one. Two tenants may share a name; nothing but
    /// the key tells a retry from another tenant.
    pub async fn create_tenant_keyed(
        &self,
        p: &Principal,
        value: CreateTenant,
        key: Option<&str>,
    ) -> Result<Value> {
        p.operator()?;
        name(&value.name)?;
        value.allowance.validate()?;
        let request = json!({"kind":"tenant.create","name":value.name,"allowance":value.allowance});
        let mut tx = self.transaction(true, false).await?;
        if let Some(key) = key
            && let Some(row) =
                crate::customer_api::operator_receipt(&mut tx, &p.id, key, &request).await?
        {
            return Ok(row);
        }
        let (row, project_id) =
            Self::create_workspace_records(&mut tx, &value.name, &value.name, &value.allowance)
                .await?;
        let id = s(&row["id"]);
        Self::audit(&mut tx, p, "tenant.create", id, id, json!({})).await?;
        Self::audit(
            &mut tx,
            p,
            "project.create",
            &project_id,
            id,
            json!({"default":true}),
        )
        .await?;
        if let Some(key) = key {
            crate::customer_api::save_operator_receipt(
                &mut tx,
                &p.id,
                key,
                Some(id),
                &request,
                &row,
            )
            .await?;
        }
        tx.commit().await?;
        Ok(row)
    }
    /// Caller authorizes admission and writes its audit in the same transaction.
    pub(crate) async fn create_workspace_records(
        tx: &mut Tx,
        name: &str,
        display_name: &str,
        a: &Allowance,
    ) -> Result<(Value, String)> {
        let id = uid();
        let row = sqlx::query_scalar::<_, Value>(&format!("INSERT INTO tenants AS t (id,name,display_name,cpu_percent,memory_mib,storage_bytes,instances,transfer_bytes) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING {WORKSPACE}"))
            .bind(&id).bind(name).bind(display_name).bind(a.cpu_percent).bind(a.memory_mib).bind(a.storage_bytes).bind(a.instances).bind(a.transfer_bytes).fetch_one(&mut **tx).await?;
        let project_id = uid();
        sqlx::query("INSERT INTO projects(id,tenant_id,name,display_name,slug,is_default) VALUES ($1,$2,'production','Production','production',true)")
            .bind(&project_id).bind(&id).execute(&mut **tx).await?;
        Ok((row, project_id))
    }
    pub async fn update_allowance(
        &self,
        p: &Principal,
        tenant: &str,
        value: UpdateAllowance,
    ) -> Result<Value> {
        self.update_allowance_keyed(p, tenant, value, None).await
    }
    /// A key is not required. With one, a retry is answered as the first
    /// call was, where without it a lowered allowance might by then be
    /// refused as below what is in use.
    pub async fn update_allowance_keyed(
        &self,
        p: &Principal,
        tenant: &str,
        value: UpdateAllowance,
        key: Option<&str>,
    ) -> Result<Value> {
        p.operator()?;
        identity(tenant)?;
        if value.allowance.is_none() && value.default_app_size.is_none() {
            return Err(Error::invalid("nothing to change"));
        }
        if let Some(allowance) = &value.allowance {
            allowance.validate()?;
        }
        if let Some(size) = &value.default_app_size
            && !matches!(size.as_str(), "small" | "medium" | "large")
        {
            return Err(Error::invalid("default app size is small, medium or large"));
        }
        // What another process leases of the allowance is recalled first:
        // a lease must not keep it from being lowered.
        if value.allowance.is_some() {
            self.recall_leases(tenant).await?;
        }
        let mut request = json!({"kind":"tenant.update","tenant":tenant,"allowance":value.allowance,"default_app_size":value.default_app_size});
        // Named only when given, so that a retry made before this could be
        // given is still the request it was.
        if let Some(expected) = value.expected_revision {
            request["expected_revision"] = json!(expected);
        }
        let mut tx = self.transaction(true, false).await?;
        Self::live_principal(&mut tx, p).await?;
        if let Some(key) = key
            && let Some(row) =
                crate::customer_api::operator_receipt(&mut tx, &p.id, key, &request).await?
        {
            return Ok(row);
        }
        if let Some(expected) = value.expected_revision {
            let current: Option<i64> = sqlx::query_scalar(
                "SELECT allowance_revision FROM tenants WHERE id=$1 AND deleted_at IS NULL FOR UPDATE",
            )
            .bind(tenant)
            .fetch_optional(&mut *tx)
            .await?;
            if current.ok_or_else(Error::missing)? != expected {
                return Err(Error::new(
                    StatusCode::CONFLICT,
                    "workspace allowance changed; read it again before changing it",
                )
                .coded("revision_conflict"));
            }
        }
        if let Some(size) = &value.default_app_size {
            let changed = sqlx::query(
                "UPDATE tenants SET default_app_size=$2 WHERE id=$1 AND deleted_at IS NULL",
            )
            .bind(tenant)
            .bind(size)
            .execute(&mut *tx)
            .await?;
            if changed.rows_affected() == 0 {
                return Err(Error::missing());
            }
            Self::audit(
                &mut tx,
                p,
                "tenant.default_app_size",
                tenant,
                tenant,
                json!({"default_app_size":size}),
            )
            .await?;
        }
        // What this gateway leased of the allowance and nobody uses is given
        // back first: a lease must not keep it from being lowered, and none
        // may outlive a lowering it would exceed. A request in flight keeps
        // what it reserved. Put back if the change is not made.
        let withheld = if value.allowance.is_some() {
            self.gateway.budgets.withhold(tenant)
        } else {
            Vec::new()
        };
        let changed = self
            .change_allowance(&mut tx, p, tenant, &value, &withheld)
            .await;
        let row = match changed {
            Ok(row) => row,
            Err(error) => {
                self.gateway.budgets.give_back(withheld);
                return Err(error);
            }
        };
        if let Some(key) = key
            && let Err(error) = crate::customer_api::save_operator_receipt(
                &mut tx,
                &p.id,
                key,
                Some(tenant),
                &request,
                &row,
            )
            .await
        {
            self.gateway.budgets.give_back(withheld);
            return Err(error);
        }
        if let Err(error) = tx.commit().await {
            self.gateway.budgets.give_back(withheld);
            return Err(error.into());
        }
        Ok(row)
    }
    async fn change_allowance(
        &self,
        tx: &mut Tx,
        p: &Principal,
        tenant: &str,
        value: &UpdateAllowance,
        withheld: &[(crate::lease::Key, String, i64)],
    ) -> Result<Value> {
        for (key, period, bytes) in withheld {
            sqlx::query("UPDATE gateway_transfer_leases SET held_bytes=GREATEST(0,held_bytes-$5),updated=clock_timestamp() WHERE session_id=$1 AND tenant_id=$2 AND project_id=$3 AND period=$4::date")
                .bind(self.gateway.session())
                .bind(&key.0)
                .bind(&key.1)
                .bind(period)
                .bind(bytes)
                .execute(&mut **tx)
                .await?;
        }
        let row = match &value.allowance {
            Some(allowance) => {
                let row = Self::set_allowance(tx, tenant, allowance).await?;
                Self::audit(tx, p, "tenant.allowance", tenant, tenant, json!(allowance)).await?;
                row
            }
            None => sqlx::query_scalar::<_, Value>(&format!(
                "SELECT {WORKSPACE} FROM tenants t WHERE id=$1 AND deleted_at IS NULL"
            ))
            .bind(tenant)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or_else(Error::missing)?,
        };
        Ok(row)
    }
    /// The caller authorizes the operation and records its audit in this transaction.
    pub(crate) async fn set_allowance(tx: &mut Tx, tenant: &str, a: &Allowance) -> Result<Value> {
        a.validate()?;
        let allowed: bool = sqlx::query_scalar("SELECT (SELECT COALESCE(sum(cpu_percent),0)<=$2 AND COALESCE(sum(memory_mib),0)<=$3 AND count(*)<=$4 FROM compute_reservations WHERE tenant_id=$1) AND (SELECT COALESCE(sum(bytes),0)<=$5 FROM storage_reservations WHERE tenant_id=$1) AND ((SELECT COALESCE(sum(used_bytes+held_bytes),0) FROM transfer_allowance_accounting WHERE tenant_id=$1 AND period=date_trunc('month',now() AT TIME ZONE 'UTC')::date)<=$6)")
            .bind(tenant).bind(a.cpu_percent).bind(a.memory_mib).bind(a.instances as i64).bind(a.storage_bytes).bind(a.transfer_bytes).fetch_one(&mut **tx).await?;
        if !allowed {
            return Err(Error::new(
                StatusCode::CONFLICT,
                "allowance is below current usage or reservations",
            ));
        }
        let row = sqlx::query_scalar::<_, Value>(&format!("UPDATE tenants AS t SET cpu_percent=$2,memory_mib=$3,storage_bytes=$4,instances=$5,transfer_bytes=$6 WHERE id=$1 AND deleted_at IS NULL RETURNING {WORKSPACE}"))
            .bind(tenant).bind(a.cpu_percent).bind(a.memory_mib).bind(a.storage_bytes).bind(a.instances).bind(a.transfer_bytes).fetch_optional(&mut **tx).await?.ok_or_else(Error::missing)?;
        Ok(row)
    }
    /// Every project of a workspace that a credential may see.
    pub async fn projects(&self, p: &Principal, tenant: &str) -> Result<Value> {
        Ok(self.project_page(p, tenant, ListPage::whole()).await?["items"].take())
    }
    pub async fn project_page(&self, p: &Principal, tenant: &str, page: ListPage) -> Result<Value> {
        p.scope(tenant, p.project_id.as_deref(), false, false)?;
        let (before, limit) = page.bounds(1000)?;
        let mut tx = self.transaction(false, false).await?;
        Self::live_principal(&mut tx, p).await?;
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tenants WHERE id=$1 AND deleted_at IS NULL)",
        )
        .bind(tenant)
        .fetch_one(&mut *tx)
        .await?;
        if !exists {
            return Err(Error::missing());
        }
        let rows = sqlx::query_scalar::<_, Value>(&format!("SELECT {PROJECT} FROM projects p WHERE p.tenant_id=$1 AND NOT p.deleted AND ($2::text IS NULL OR p.id=$2) AND ($3::text IS NULL OR (p.created,p.id)<(SELECT c.created,c.id FROM projects c WHERE c.id=$3 AND c.tenant_id=$1 AND NOT c.deleted AND ($2::text IS NULL OR c.id=$2))) ORDER BY p.created DESC,p.id DESC LIMIT $4"))
            .bind(tenant).bind(&p.project_id).bind(before).bind(limit + 1).fetch_all(&mut *tx).await?;
        Ok(ListPage::page(rows, limit))
    }
    pub async fn create_project(&self, p: &Principal, tenant: &str, value: Named) -> Result<Value> {
        self.create_project_keyed(p, tenant, value, None).await
    }
    pub async fn create_project_keyed(
        &self,
        p: &Principal,
        tenant: &str,
        value: Named,
        key: Option<&str>,
    ) -> Result<Value> {
        p.scope(tenant, None, true, false)?;
        let request = json!({"kind":"project.create","name":value.name});
        let (display_name, slug) = crate::workspaces::project_name(&value.name)?;
        let mut tx = self.transaction(true, false).await?;
        Self::live_principal(&mut tx, p).await?;
        Self::require_workspace_active(&mut tx, tenant).await?;
        if let Some(key) = key
            && let Some(row) = crate::customer_api::receipt(&mut tx, tenant, key, &request).await?
        {
            return Ok(row);
        }
        Self::metadata_limit(&mut tx, tenant, "projects", MAX_PROJECTS).await?;
        let id = uid();
        let row = sqlx::query_scalar::<_, Value>(
            &format!("INSERT INTO projects AS p (id,tenant_id,name,display_name,slug) VALUES ($1,$2,$3,$4,$3) RETURNING {PROJECT}"),
        )
        .bind(&id)
        .bind(tenant)
        .bind(slug)
        .bind(display_name)
        .fetch_one(&mut *tx)
        .await?;
        Self::audit(&mut tx, p, "project.create", &id, tenant, json!({})).await?;
        if let Some(key) = key {
            crate::customer_api::save_receipt(&mut tx, tenant, key, &request, &row).await?;
        }

        tx.commit().await?;
        Ok(row)
    }
    /// A project that is gone is kept as a row, because what was done in it
    /// (operations, usage, the audit trail) still names it.
    pub(crate) const PROJECT_MIGRATION: &'static str =
        "ALTER TABLE projects ADD COLUMN IF NOT EXISTS deleted boolean NOT NULL DEFAULT false";

    /// Gives a project another name, and the slug made of it.
    pub async fn rename_project(
        &self,
        p: &Principal,
        tenant: &str,
        project: &str,
        value: Named,
        key: &str,
    ) -> Result<Value> {
        p.scope(tenant, None, true, false)?;
        let (display_name, slug) = crate::workspaces::project_name(&value.name)?;
        let request = json!({"kind":"project.rename","project":project,"name":value.name});
        let mut tx = self.transaction(true, false).await?;
        Self::project(&mut tx, p, tenant, project, true).await?;
        if let Some(row) = crate::customer_api::receipt(&mut tx, tenant, key, &request).await? {
            return Ok(row);
        }
        let row = sqlx::query_scalar::<_, Value>(&format!("UPDATE projects AS p SET name=$3,slug=$3,display_name=$4 WHERE p.tenant_id=$1 AND p.id=$2 AND NOT p.deleted RETURNING {PROJECT}"))
            .bind(tenant)
            .bind(project)
            .bind(&slug)
            .bind(&display_name)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(Error::missing)?;
        Self::audit(
            &mut tx,
            p,
            "project.rename",
            project,
            tenant,
            json!({"name":display_name,"slug":slug}),
        )
        .await?;
        crate::customer_api::save_receipt(&mut tx, tenant, key, &request, &row).await?;
        tx.commit().await?;
        Ok(row)
    }
    /// Removes a project that holds nothing. What was done in it stays: its
    /// operations, its usage, its part of the audit trail. Its name is
    /// free for another.
    pub async fn delete_project(
        &self,
        p: &Principal,
        tenant: &str,
        project: &str,
        key: &str,
    ) -> Result<Value> {
        p.scope(tenant, None, true, false)?;
        let request = json!({"kind":"project.delete","project":project});
        let mut tx = self.transaction(true, false).await?;
        Self::live_principal(&mut tx, p).await?;
        // Before the project is looked for: the retry of a deletion that
        // was made finds its receipt, not a project that is gone.
        identity(project)?;
        if let Some(row) = crate::customer_api::receipt(&mut tx, tenant, key, &request).await? {
            return Ok(row);
        }
        Self::project(&mut tx, p, tenant, project, true).await?;
        let found: (bool, bool) = sqlx::query_as("SELECT p.is_default,
            EXISTS(SELECT 1 FROM apps a WHERE a.tenant_id=p.tenant_id AND a.project_id=p.id AND NOT a.deleted)
            OR EXISTS(SELECT 1 FROM artifacts a WHERE a.tenant_id=p.tenant_id AND a.project_id=p.id AND a.retired_at IS NULL)
            OR EXISTS(SELECT 1 FROM secrets s WHERE s.tenant_id=p.tenant_id AND s.project_id=p.id)
            OR EXISTS(SELECT 1 FROM external_endpoints e WHERE e.tenant_id=p.tenant_id AND e.project_id=p.id AND NOT e.deleted)
            OR EXISTS(SELECT 1 FROM external_https_endpoints e WHERE e.tenant_id=p.tenant_id AND e.project_id=p.id AND NOT e.deleted)
            OR EXISTS(SELECT 1 FROM executions e WHERE e.tenant_id=p.tenant_id AND e.project_id=p.id AND e.reserved)
            FROM projects p WHERE p.tenant_id=$1 AND p.id=$2 FOR UPDATE OF p")
            .bind(tenant)
            .bind(project)
            .fetch_one(&mut *tx)
            .await?;
        if found.0 {
            return Err(Error::new(
                StatusCode::CONFLICT,
                "a workspace's default project is not deleted",
            )
            .coded("in_use"));
        }
        if found.1 {
            return Err(Error::new(
                StatusCode::CONFLICT,
                "project still holds apps, artifacts, secrets, connections or runs; delete those first",
            )
            .coded("in_use"));
        }
        // Its names are given up, so that another project may take them.
        sqlx::query("UPDATE projects SET deleted=true,name=id,slug=id,display_name=display_name||' (deleted '||id||')' WHERE tenant_id=$1 AND id=$2")
            .bind(tenant)
            .bind(project)
            .execute(&mut *tx)
            .await?;
        // A key that was this project's opens nothing now.
        sqlx::query("UPDATE credentials SET revoked=true WHERE tenant_id=$1 AND project_id=$2 AND NOT revoked")
            .bind(tenant)
            .bind(project)
            .execute(&mut *tx)
            .await?;
        let row = json!({"id":project});
        Self::audit(&mut tx, p, "project.delete", project, tenant, json!({})).await?;
        crate::customer_api::save_receipt(&mut tx, tenant, key, &request, &row).await?;
        tx.commit().await?;
        Ok(row)
    }
    pub async fn revoke_credential(
        &self,
        p: &Principal,
        tenant: &str,
        credential: &str,
    ) -> Result<Value> {
        p.scope(tenant, None, false, true)?;
        identity(credential)?;
        let mut tx = self.transaction(true, false).await?;
        Self::live_principal(&mut tx, p).await?;
        let row = Self::revoke_credential_in_tx(&mut tx, tenant, credential).await?;
        Self::audit(
            &mut tx,
            p,
            "credential.revoke",
            credential,
            tenant,
            json!({}),
        )
        .await?;
        tx.commit().await?;
        Ok(row)
    }
    pub(crate) async fn revoke_credential_in_tx(
        tx: &mut Tx,
        tenant: &str,
        credential: &str,
    ) -> Result<Value> {
        let row = sqlx::query_scalar::<_, Value>("UPDATE credentials SET revoked=true WHERE tenant_id=$1 AND id=$2 RETURNING jsonb_build_object('id',id)")
            .bind(tenant).bind(credential).fetch_optional(&mut **tx).await?.ok_or_else(Error::missing)?;
        Ok(row)
    }
    #[doc(hidden)]
    /// Refuses another row of `table` for `tenant` once it has `limit`.
    ///
    /// None of these rows is charged to an allowance, and some are never
    /// deleted: without a bound, one workspace could fill the database that
    /// every workspace shares.
    pub(crate) async fn metadata_limit(
        tx: &mut Tx,
        tenant: &str,
        table: &str,
        limit: i64,
    ) -> Result<()> {
        let counted = match table {
            "secrets" => "SELECT count(*) FROM secrets WHERE tenant_id=$1".to_owned(),
            // Soft-deleted apps and projects stay as tombstones for history,
            // not as active workspace objects counting toward the cap.
            "apps" => "SELECT count(*) FROM apps WHERE tenant_id=$1 AND NOT deleted".to_owned(),
            "projects" => "SELECT count(*) FROM projects WHERE tenant_id=$1 AND NOT deleted".to_owned(),
            // Those that still open anything.
            "credentials" => "SELECT count(*) FROM credentials WHERE tenant_id=$1 AND NOT revoked AND expires>now()".to_owned(),
            _ => return Err(Error::internal()),
        };
        let count: i64 = sqlx::query_scalar(&counted)
            .bind(tenant)
            .fetch_one(&mut **tx)
            .await?;
        if count >= limit {
            return Err(crate::db::quota("workspace metadata limit exhausted"));
        }
        Ok(())
    }
    pub async fn upload(
        &self,
        p: &Principal,
        tenant: &str,
        project: &str,
        data: &[u8],
    ) -> Result<Value> {
        p.scope(tenant, Some(project), true, false)?;
        if !(8..=MAX_UPLOAD).contains(&data.len()) || &data[..8] != b"\0asm\x0d\0\x01\0" {
            return Err(Error::invalid("expected a WASI component, maximum 16 MiB"));
        }
        let digest = digest(data);
        let mut tx = self.transaction(true, false).await?;
        Self::project(&mut tx, p, tenant, project, true).await?;
        let existing = sqlx::query_scalar::<_, Value>("SELECT to_jsonb(a) FROM artifacts a WHERE tenant_id=$1 AND project_id=$2 AND digest=$3")
            .bind(tenant).bind(project).bind(&digest).fetch_optional(&mut *tx).await?;
        if let Some(row) = &existing
            && row["retired_at"].is_null()
        {
            let row = sqlx::query_scalar::<_, Value>(&format!(
                "UPDATE artifacts a SET last_uploaded_at=now() WHERE id=$1 RETURNING {ARTIFACT}"
            ))
            .bind(s(&row["id"]))
            .fetch_one(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(row);
        }
        let fits: bool = sqlx::query_scalar("SELECT storage_bytes >= $2+(SELECT COALESCE(sum(bytes),0) FROM storage_reservations WHERE tenant_id=$1) FROM tenants WHERE id=$1")
            .bind(tenant).bind(data.len() as i64).fetch_one(&mut *tx).await?;
        if !fits {
            return Err(crate::db::quota("tenant storage allowance exhausted"));
        }
        // Durable bytes precede the metadata commit. Failed transactions can leave an
        // unreferenced blob, but never a database record pointing to incomplete bytes.
        let target = self.state.join("blobs").join(&digest);
        let dir = self.state.join("blobs");
        let content = data.to_vec();
        let (mut tx, written) = guarded_blocking(tx, move || -> Result<()> {
            if target.try_exists()? {
                if crate::model::digest(fs::read(&target)?) != digest {
                    return Err(Error::internal());
                }
                return Ok(());
            }
            let temporary = dir.join(format!(".upload-{}", uid()));
            let result = (|| {
                private_file(&temporary, &content)?;
                fs::rename(&temporary, &target)?;
                fs::File::open(&dir)?.sync_all()?;
                Ok(())
            })();
            if temporary.exists() {
                let _ = fs::remove_file(&temporary);
            }
            result
        })
        .await?;
        written?;
        let id = existing
            .as_ref()
            .map(|v| s(&v["id"]).to_owned())
            .unwrap_or_else(uid);
        let digest = crate::model::digest(data);
        let row = sqlx::query_scalar::<_, Value>(&format!("INSERT INTO artifacts AS a (id,tenant_id,project_id,digest,size) VALUES ($1,$2,$3,$4,$5) ON CONFLICT(id) DO UPDATE SET retired_at=NULL,last_uploaded_at=now() RETURNING {ARTIFACT}"))
            .bind(&id).bind(tenant).bind(project).bind(&digest).bind(data.len() as i64).fetch_one(&mut *tx).await?;
        sqlx::query("INSERT INTO artifact_validations(artifact_id,tenant_id,project_id,runtime) VALUES($1,$2,$3,$4) ON CONFLICT(artifact_id) DO UPDATE SET state='pending',inspection=NULL,error=NULL,node_id=NULL,node_boot=NULL,lease_until=NULL,generation=artifact_validations.generation+1,available_at=now(),updated=now()")
            .bind(&id).bind(tenant).bind(project).bind(crate::artifacts::RUNTIME).execute(&mut *tx).await?;
        Self::audit(
            &mut tx,
            p,
            "artifact.upload",
            &id,
            tenant,
            json!({"digest": digest, "bytes": data.len()}),
        )
        .await?;
        tx.commit().await?;
        Ok(row)
    }
    /// A project's operations, as the API shows one: what was asked, of
    /// what, and how it stands. Not the key or the hash of the request that
    /// asked it, which are the caller's own and nobody else's to read.
    async fn operations(
        &self,
        p: &Principal,
        tenant: &str,
        project: &str,
        id: Option<&str>,
        page: ListPage,
    ) -> Result<Value> {
        if let Some(id) = id {
            identity(id)?;
        }
        let (before, limit) = page.bounds(1000)?;
        let mut tx = self.transaction(false, false).await?;
        Self::project(&mut tx, p, tenant, project, false).await?;
        let mut rows = sqlx::query_scalar::<_, Value>(&format!(
            "SELECT {OPERATION} FROM operations o {OPERATION_RUN} WHERE o.tenant_id=$1 AND o.project_id=$2 AND ($3::text IS NULL OR o.id=$3) AND ($4::text IS NULL OR (o.created,o.id)<(SELECT c.created,c.id FROM operations c WHERE c.id=$4 AND c.tenant_id=$1 AND c.project_id=$2)) ORDER BY o.created DESC,o.id DESC LIMIT $5"
        ))
        .bind(tenant)
        .bind(project)
        .bind(id)
        .bind(before)
        .bind(limit + 1)
        .fetch_all(&mut *tx)
        .await?;
        if id.is_some() {
            rows.pop().ok_or_else(Error::missing)
        } else {
            Ok(ListPage::page(rows, limit))
        }
    }
    /// One thing of a kind a project holds, or all of that kind: for the
    /// control plane's own reads.
    pub async fn resources(
        &self,
        p: &Principal,
        tenant: &str,
        project: &str,
        kind: &str,
        id: Option<&str>,
    ) -> Result<Value> {
        let mut found = self
            .resource_page(p, tenant, project, kind, id, ListPage::whole())
            .await?;
        Ok(if id.is_some() {
            found
        } else {
            found["items"].take()
        })
    }
    /// One thing of a kind a project holds, or a page of that kind.
    pub async fn resource_page(
        &self,
        p: &Principal,
        tenant: &str,
        project: &str,
        kind: &str,
        id: Option<&str>,
        page: ListPage,
    ) -> Result<Value> {
        // Only this exhaustive mapping may introduce an SQL identifier.
        if kind == "external-endpoints" {
            return self
                .external_connections(p, tenant, project, id, page)
                .await;
        }
        if kind == "operations" {
            return self.operations(p, tenant, project, id, page).await;
        }
        let (table, projection) = match kind {
            "artifacts" => ("artifacts", ARTIFACT_OF_R),
            "deployments" => ("deployments", "to_jsonb(r)"),
            "executions" => ("executions", "to_jsonb(r)"),
            "operations" => ("operations", "to_jsonb(r)"),
            "routes" => ("routes", "to_jsonb(r)"),
            "networks" => ("networks", "to_jsonb(r)"),
            "external-endpoints" => ("external_endpoints", "to_jsonb(r)"),
            "grants" => ("network_grants", "to_jsonb(r)"),
            "secrets" => (
                "secrets",
                "jsonb_build_object('id',id,'name',name,'created',created)",
            ),
            _ => return Err(Error::missing()),
        };
        if let Some(id) = id {
            identity(id)?;
        }
        let mut tx = self.transaction(false, false).await?;
        Self::project(&mut tx, p, tenant, project, false).await?;
        let (before, limit) = page.bounds(1000)?;
        let query = format!(
            "SELECT {projection} FROM {table} r WHERE r.tenant_id=$1 AND r.project_id=$2 AND ($3::text IS NULL OR r.id=$3) AND ($4<>'artifacts' OR to_jsonb(r)->>'retired_at' IS NULL) AND {} ORDER BY r.created DESC,r.id DESC LIMIT $6",
            after_cursor(
                table,
                5,
                "c.tenant_id=$1 AND c.project_id=$2 AND ($4<>'artifacts' OR to_jsonb(c)->>'retired_at' IS NULL)"
            )
        );
        let mut rows = sqlx::query_scalar::<_, Value>(&query)
            .bind(tenant)
            .bind(project)
            .bind(id)
            .bind(kind)
            .bind(before)
            .bind(limit + 1)
            .fetch_all(&mut *tx)
            .await?;
        if id.is_some() {
            rows.pop().ok_or_else(Error::missing)
        } else {
            Ok(ListPage::page(rows, limit))
        }
    }
}

#[cfg(test)]
mod purpose_cipher_tests {
    use super::purpose_cipher;

    #[test]
    fn a_purposes_cipher_opens_nothing_of_anothers_or_of_the_keys_own() {
        let key = fernet::Fernet::generate_key();
        let own = fernet::Fernet::new(&key).unwrap();
        let channel = purpose_cipher(&key, "run-channel").unwrap();
        let other = purpose_cipher(&key, "something-else").unwrap();
        let sealed = channel.encrypt(b"credential");
        assert_eq!(channel.decrypt(&sealed).unwrap(), b"credential");
        // The same purpose under the same key is the same cipher.
        assert_eq!(
            purpose_cipher(&key, "run-channel")
                .unwrap()
                .decrypt(&sealed)
                .unwrap(),
            b"credential"
        );
        assert!(other.decrypt(&sealed).is_err());
        assert!(own.decrypt(&sealed).is_err());
        assert!(channel.decrypt(&own.encrypt(b"secret")).is_err());
        // Another key's cipher for the purpose opens nothing either.
        let elsewhere = purpose_cipher(&fernet::Fernet::generate_key(), "run-channel").unwrap();
        assert!(elsewhere.decrypt(&sealed).is_err());
        assert!(purpose_cipher("not a key", "run-channel").is_err());
    }
}
#[cfg(test)]
mod guarded_io_tests {
    use super::guarded_blocking;
    use tokio::sync::oneshot;
    #[derive(Debug)]
    struct Guard(Option<oneshot::Sender<()>>);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = self.0.take().unwrap().send(());
        }
    }
    #[tokio::test]
    async fn cancellation_keeps_guard_until_blocking_work_has_finished() {
        let (dropped, mut drop_rx) = oneshot::channel();
        let (started, start_rx) = oneshot::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        let task = tokio::spawn(guarded_blocking(Guard(Some(dropped)), move || {
            started.send(()).unwrap();
            release_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
        }));
        start_rx.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        let before = drop_rx.try_recv();
        release.send(()).unwrap();
        assert!(matches!(before, Err(oneshot::error::TryRecvError::Empty)));
        tokio::time::timeout(std::time::Duration::from_secs(5), drop_rx)
            .await
            .unwrap()
            .unwrap();
    }
}
