//! WebSocket for HTTP apps, terminated at the gateway.
//!
//! `wasi:http` has no connection upgrade, so a component cannot accept a
//! WebSocket. The gateway does it for an app that asks (`websocket: true` in
//! its configuration): it holds the client's connection and gives the app
//! each event as an ordinary request to a reserved path of the app's own
//! handler, with the connection's id in the `fenders-connection` header:
//!
//! - `POST /_fenders/ws/connect` when a client asks to connect, with the
//!   path and query it asked for in `fenders-path`. A 2xx answer accepts the
//!   client; any other refuses the upgrade with that status.
//! - `POST /_fenders/ws/message` for each message, as the body: text or
//!   binary by content type. A body in the answer is sent back on the same
//!   connection.
//! - `POST /_fenders/ws/disconnect` when the connection has closed: once,
//!   best effort, its answer ignored.
//!
//! A client cannot ask for `/_fenders/…` itself. The app sends to a
//! connection, closes one or lists those open by calling the run channel
//! over its host-bound origin ([`ORIGIN`]), from any of its executions:
//! see [`crate::run_channel`].
//!
//! Events are requests like any other: admitted, counted against the
//! workspace's limits and transfer allowance, taken by whichever execution
//! is free. So a connection belongs to no execution, and outlives a new
//! release, scaling in and a restart of the app. A connection's messages
//! are given to the app one at a time, in order; while one is with the app
//! the gateway reads no more from that client.
//!
//! Connections are held in this process's memory: a restart closes them.
//! Each is one row among the app's requests (`app_http_runs`, its
//! `websocket` column): opened when the app accepted it, finished when it
//! closed with how many messages and bytes passed each way. Its events are
//! not rows. A row left open by a restart is finished as unknown.
use crate::{
    api::ApiState,
    error::{Error, Result},
    model::uid,
};
use axum::{
    body::{Body, Bytes},
    extract::{
        FromRequestParts, Request,
        ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::sync::mpsc;

/// The host-bound origin an app with WebSocket calls the run channel at.
pub const ORIGIN: &str = "http://fenders.internal";
/// Paths under this are the platform's: events go to them, clients cannot.
pub const RESERVED: &str = "/_fenders/";

/// Whether `path` targets the platform-reserved `/_fenders` namespace before or
/// after percent-decoding and dot-segment / duplicate-slash normalization.
pub fn is_reserved_path(path: &str) -> bool {
    fn normalized_reserved(raw: &str) -> bool {
        let mut segments: Vec<&str> = Vec::new();
        for seg in raw.split('/') {
            match seg {
                "" | "." => continue,
                ".." => {
                    segments.pop();
                }
                other => segments.push(other),
            }
        }
        segments
            .first()
            .is_some_and(|first| first.eq_ignore_ascii_case("_fenders"))
    }
    if normalized_reserved(path) {
        return true;
    }
    match percent_encoding::percent_decode_str(path).decode_utf8() {
        Ok(decoded) => normalized_reserved(&decoded),
        Err(_) => true,
    }
}
/// The largest message, either way.
pub const MAX_MESSAGE: usize = 1024 * 1024;
/// Connections one app and one workspace may have open.
const MAX_PER_APP: usize = 1000;
pub(crate) const MAX_PER_WORKSPACE: usize = 4000;
/// Messages a connection may send in one second.
const MAX_PER_SECOND: u32 = 20;
/// How often a quiet connection is pinged, and how long one may send
/// nothing at all, a pong included.
const PING: Duration = Duration::from_secs(30);
const SILENT: Duration = Duration::from_secs(75);

/// What the app sends a connection.
pub enum Push {
    Text(String),
    Binary(Bytes),
    Close,
}

struct Open {
    app: String,
    tenant: String,
    project: String,
    push: mpsc::Sender<Push>,
    /// Bytes pushed to it and not yet taken to be sent.
    queued: usize,
}

/// The most bytes that wait to be sent to one connection, and to all of an
/// app's together. A client that does not read holds what it is sent in this
/// process's memory: this much of it, after which the app is told the
/// connection is not taking more.
const MAX_QUEUED: usize = 4 * 1024 * 1024;
const MAX_QUEUED_PER_APP: usize = 64 * 1024 * 1024;

impl Push {
    fn bytes(&self) -> usize {
        match self {
            Self::Text(text) => text.len(),
            Self::Binary(bytes) => bytes.len(),
            Self::Close => 0,
        }
    }
}

/// The connections open now.
#[derive(Default)]
pub struct Sockets {
    open: Mutex<HashMap<String, Open>>,
}

impl Sockets {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Open>> {
        self.open.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Opens connection `id` of `app`, unless the app or its workspace has
    /// as many as it may. Public for tests, which stand in for a client.
    #[doc(hidden)]
    pub fn open(
        &self,
        id: &str,
        app: &str,
        tenant: &str,
        project: &str,
    ) -> Option<mpsc::Receiver<Push>> {
        self.open_within(id, app, tenant, project, MAX_PER_WORKSPACE as i64)
    }

    /// As [`open`](Self::open), with this process's share of the
    /// workspace's connections ([`crate::shares`]).
    pub(crate) fn open_within(
        &self,
        id: &str,
        app: &str,
        tenant: &str,
        project: &str,
        workspace: i64,
    ) -> Option<mpsc::Receiver<Push>> {
        let mut open = self.lock();
        if open.values().filter(|c| c.app == app).count() >= MAX_PER_APP
            || open.values().filter(|c| c.tenant == tenant).count() as i64 >= workspace
        {
            return None;
        }
        let (push, pushed) = mpsc::channel(32);
        open.insert(
            id.to_owned(),
            Open {
                app: app.to_owned(),
                tenant: tenant.to_owned(),
                project: project.to_owned(),
                push,
                queued: 0,
            },
        );
        Some(pushed)
    }

    /// The workspace's connections this process holds.
    pub fn count(&self, tenant: &str) -> i64 {
        self.lock().values().filter(|c| c.tenant == tenant).count() as i64
    }

    fn closed(&self, id: &str) {
        self.lock().remove(id);
    }

    /// The workspace and project of connection `id`, if `app` has it open.
    pub fn owner(&self, app: &str, id: &str) -> Option<(String, String)> {
        let open = self.lock();
        let found = open.get(id).filter(|c| c.app == app)?;
        Some((found.tenant.clone(), found.project.clone()))
    }

    /// Sends `push` to connection `id` of `app`. False when the app has no
    /// such connection open, or it is not taking what it is sent.
    pub async fn push(&self, app: &str, id: &str, push: Push) -> bool {
        let bytes = push.bytes();
        let sender = {
            let mut open = self.lock();
            let of_app: usize = open
                .values()
                .filter(|c| c.app == app)
                .map(|c| c.queued)
                .sum();
            match open.get_mut(id).filter(|c| c.app == app) {
                Some(found)
                    if found.queued + bytes <= MAX_QUEUED
                        && of_app + bytes <= MAX_QUEUED_PER_APP =>
                {
                    found.queued += bytes;
                    found.push.clone()
                }
                _ => return false,
            }
        };
        let sent = tokio::time::timeout(Duration::from_secs(5), sender.send(push))
            .await
            .is_ok_and(|sent| sent.is_ok());
        if !sent {
            self.taken(id, bytes);
        }
        sent
    }

    /// `bytes` pushed to connection `id` no longer wait: they were taken to
    /// be sent, or never queued.
    fn taken(&self, id: &str, bytes: usize) {
        if let Some(found) = self.lock().get_mut(id) {
            found.queued = found.queued.saturating_sub(bytes);
        }
    }

    /// The ids of `app`'s open connections.
    pub fn list(&self, app: &str) -> Vec<String> {
        let open = self.lock();
        let mut ids: Vec<String> = open
            .iter()
            .filter(|(_, c)| c.app == app)
            .map(|(id, _)| id.clone())
            .collect();
        ids.sort();
        ids
    }
}

/// Headers an event carries to the app beside those any request may: set
/// by the gateway, never taken from a client.
#[derive(Clone)]
pub struct EventHeaders(pub Vec<(&'static str, String)>);
/// Marks an event that is not listed among the app's requests.
#[derive(Clone)]
pub struct Unlisted;

/// An app's answer to an event, and an event that is with the app.
type Answer = Result<(StatusCode, HeaderMap, Bytes)>;
type Answering = std::pin::Pin<Box<dyn Future<Output = Answer> + Send>>;

/// Whether `headers` ask for a WebSocket.
pub fn wanted(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

/// Gives the app one event of connection `id` and returns its answer.
async fn event(
    state: &ApiState,
    host: &str,
    id: &str,
    name: &str,
    path: Option<&str>,
    content_type: Option<&str>,
    body: Bytes,
) -> Result<(StatusCode, HeaderMap, Bytes)> {
    let mut headers = vec![("fenders-connection", id.to_owned())];
    if let Some(path) = path {
        headers.push(("fenders-path", path.to_owned()));
    }
    let mut request = Request::builder()
        .method("POST")
        .uri(format!("{RESERVED}ws/{name}"))
        .header(header::HOST, host)
        .extension(EventHeaders(headers));
    if let Some(content_type) = content_type {
        request = request.header(header::CONTENT_TYPE, content_type);
    }
    // Events are counted, not listed: a connection is one line in Events.
    let request = request.extension(Unlisted);
    let request = request
        .body(Body::from(body))
        .map_err(|_| Error::internal())?;
    let response = crate::api::gateway_event(state.clone(), request).await?;
    let (parts, body) = response.into_parts();
    let body = axum::body::to_bytes(body, MAX_MESSAGE).await.map_err(|_| {
        Error::new(
            StatusCode::BAD_GATEWAY,
            "the app's answer was cut short or too large",
        )
    })?;
    Ok((parts.status, parts.headers, body))
}

/// Answers a client's request for a WebSocket to the app at `host`.
pub async fn accept(state: ApiState, host: String, request: Request) -> Result<Response> {
    let _permit = crate::api::acquire_gateway_permit()?;
    let (mut parts, _) = request.into_parts();
    // Validate the RFC 6455 upgrade headers before touching the database or
    // admission state, so spoofed `Upgrade: websocket` requests cannot bypass
    // gateway caches and rate limits to hammer PostgreSQL.
    if parts.method != axum::http::Method::GET
        || !wanted(&parts.headers)
        || parts
            .headers
            .get(header::SEC_WEBSOCKET_VERSION)
            .and_then(|v| v.to_str().ok())
            != Some("13")
        || !parts
            .headers
            .get(header::SEC_WEBSOCKET_KEY)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|k| !k.is_empty())
    {
        return Err(Error::invalid("not a WebSocket request"));
    }
    if state.store.gateway.outage.past_bound() {
        return Err(Error::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "service unavailable",
        ));
    }
    match state.store.ingress_hosts.get(&host) {
        Some(None) => {
            return Err(Error::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "service unavailable",
            ));
        }
        Some(Some((tenant, limit))) if state.store.http_rates.exhausted(&tenant, limit) => {
            return Err(crate::db::quota("ingress allowance exhausted"));
        }
        _ => {}
    }
    let app = state.store.websocket_app(&host).await?.ok_or_else(|| {
        Error::new(
            StatusCode::UPGRADE_REQUIRED,
            "this app accepts no WebSocket connections",
        )
    })?;
    let upgrade = WebSocketUpgrade::from_request_parts(&mut parts, &())
        .await
        .map_err(|_| Error::invalid("not a WebSocket request"))?;
    let id = uid();
    let path = parts
        .uri
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_owned();
    // The app decides whether the client may connect.
    let (status, ..) = event(
        &state,
        &host,
        &id,
        "connect",
        Some(&path),
        None,
        Bytes::new(),
    )
    .await?;
    if !status.is_success() {
        state
            .store
            .websocket_refused(&id, &app.0, &path, status)
            .await?;
        return Ok(status.into_response());
    }
    let workspace = match state.store.gateway.shares.of(&app.1) {
        Some(share) => share.connections,
        None => match state.store.retake_share(&app.1, None).await {
            Some((share, _)) => share.connections,
            None => {
                let _ = event(&state, &host, &id, "disconnect", None, None, Bytes::new()).await;
                return Err(Error::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "gateway capacity unavailable",
                ));
            }
        },
    };
    let Some(pushed) = state
        .store
        .sockets
        .open_within(&id, &app.0, &app.1, &app.2, workspace)
    else {
        let _ = event(&state, &host, &id, "disconnect", None, None, Bytes::new()).await;
        return Err(Error::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too many connections are open",
        ));
    };
    // The connection has a place now. It is given up when the connection is
    // served to its end, and also when it never is: recording it fails, this
    // call is dropped with its client, or the upgrade is not completed.
    let held = held(state.clone(), &host, &id);
    state.store.websocket_opened(&id, &app.0, &path).await?;
    Ok(upgrade
        .max_message_size(MAX_MESSAGE)
        .max_frame_size(MAX_MESSAGE)
        .on_upgrade(move |socket| serve(state, host, id, socket, pushed, held)))
}

/// An open connection's place among those of its app and workspace. Dropped
/// before the connection was served, it gives the place back, closes its
/// record and tells the app the client is gone, as the end of serving does.
pub struct Held {
    state: ApiState,
    host: String,
    id: String,
    served: bool,
}

/// The place of connection `id`, which [`Sockets::open`] opened. Public for
/// tests, which stand in for a client that goes away before its upgrade.
#[doc(hidden)]
pub fn held(state: ApiState, host: &str, id: &str) -> Held {
    Held {
        state,
        host: host.to_owned(),
        id: id.to_owned(),
        served: false,
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.state.store.sockets.closed(&self.id);
        if self.served {
            return;
        }
        let (state, host, id) = (self.state.clone(), self.host.clone(), self.id.clone());
        tokio::spawn(async move {
            let _ = state.store.websocket_closed(&id, [0; 4]).await;
            let _ = event(&state, &host, &id, "disconnect", None, None, Bytes::new()).await;
        });
    }
}

/// Serves one connection until it closes.
async fn serve(
    state: ApiState,
    host: String,
    id: String,
    mut socket: WebSocket,
    mut pushed: mpsc::Receiver<Push>,
    mut held: Held,
) {
    // Served from here: this function closes it.
    held.served = true;
    let closing = |code: u16, reason: &'static str| {
        Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        }))
    };
    let mut ping = tokio::time::interval(PING);
    ping.tick().await;
    let mut heard = Instant::now();
    let (mut second, mut count) = (Instant::now(), 0u32);
    // What passed over it: messages and bytes from the client, then to it.
    let mut passed = [0u64; 4];
    // The message that is with the app, if one is.
    let mut answering: Option<Answering> = None;
    loop {
        tokio::select! {
            // Its answer, sent back on the same connection when it has a body.
            answer = async { answering.as_mut().unwrap().await }, if answering.is_some() => {
                answering = None;
                match answer {
                    Ok((status, headers, body)) if status.is_success() && !body.is_empty() => {
                        let text = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|v| v.starts_with("text/"));
                        passed[2] += 1;
                        passed[3] += body.len() as u64;
                        let reply = match String::from_utf8(body.to_vec()) {
                            Ok(text_body) if text => Message::Text(text_body.into()),
                            _ => Message::Binary(body),
                        };
                        if socket.send(reply).await.is_err() { break; }
                    }
                    Ok(_) => {}
                    // The workspace's limits or allowance: the client is told to stop.
                    Err(error) if error.status == StatusCode::TOO_MANY_REQUESTS => {
                        let _ = socket.send(closing(1013, "try again later")).await;
                        break;
                    }
                    // Suspended workspace or deleted/disabled app: close the socket.
                    Err(error) if error.status == StatusCode::FORBIDDEN => {
                        let _ = socket.send(closing(1008, "workspace suspended")).await;
                        break;
                    }
                    Err(error)
                        if matches!(
                            error.status,
                            StatusCode::NOT_FOUND | StatusCode::SERVICE_UNAVAILABLE
                        ) =>
                    {
                        let _ = socket.send(closing(1001, "app unavailable")).await;
                        break;
                    }
                    Err(_) => {}
                }
            }
            // What the app sends this connection.
            push = pushed.recv() => {
                if let Some(push) = &push {
                    state.store.sockets.taken(&id, push.bytes());
                }
                if let Some(Push::Text(_) | Push::Binary(_)) = &push {
                    passed[2] += 1;
                }
                passed[3] += match &push {
                    Some(Push::Text(text)) => text.len() as u64,
                    Some(Push::Binary(bytes)) => bytes.len() as u64,
                    _ => 0,
                };
                let sent = match push {
                    Some(Push::Text(text)) => socket.send(Message::Text(text.into())).await,
                    Some(Push::Binary(bytes)) => socket.send(Message::Binary(bytes)).await,
                    Some(Push::Close) | None => {
                        let _ = socket.send(closing(1000, "closed by the app")).await;
                        break;
                    }
                };
                if sent.is_err() { break; }
            }
            // The client's next message, read only when the last has been answered.
            received = socket.recv(), if answering.is_none() => {
                let Some(Ok(message)) = received else { break };
                heard = Instant::now();
                let (content_type, body) = match message {
                    Message::Text(text) => ("text/plain; charset=utf-8", Bytes::from(text.as_str().to_owned())),
                    Message::Binary(bytes) => ("application/octet-stream", bytes),
                    Message::Close(_) => break,
                    Message::Ping(_) | Message::Pong(_) => continue,
                };
                if second.elapsed() >= Duration::from_secs(1) {
                    (second, count) = (Instant::now(), 0);
                }
                passed[0] += 1;
                passed[1] += body.len() as u64;
                count += 1;
                if count > MAX_PER_SECOND {
                    let _ = socket.send(closing(1008, "too many messages")).await;
                    break;
                }
                let (state, host, id) = (state.clone(), host.clone(), id.clone());
                answering = Some(Box::pin(async move {
                    event(&state, &host, &id, "message", None, Some(content_type), body).await
                }));
            }
            _ = ping.tick() => {
                if heard.elapsed() >= SILENT || socket.send(Message::Ping(Bytes::new())).await.is_err() {
                    break;
                }
            }
        }
    }
    drop(held);
    // A message still with the app is seen to its end: dropping it would
    // leave its request unsettled until its reservation lapsed.
    if let Some(answer) = answering {
        let _ = answer.await;
    }
    let _ = state.store.websocket_closed(&id, passed).await;
    let _ = event(&state, &host, &id, "disconnect", None, None, Bytes::new()).await;
}

impl crate::store::Store {
    /// The app at `host`, its workspace and project, when it is enabled,
    /// serves HTTP and accepts WebSocket connections.
    pub(crate) async fn websocket_app(
        &self,
        host: &str,
    ) -> Result<Option<(String, String, String)>> {
        use crate::{
            args,
            db::{optional, s},
        };
        let mut tx = self.transaction(false, false).await?;
        Ok(optional(&mut tx,"SELECT a.id,a.tenant_id,a.project_id FROM app_http h JOIN apps a ON a.id=h.app_id JOIN app_triggers t ON t.app_id=a.id JOIN tenants w ON w.id=a.tenant_id WHERE h.hostname=$1 AND NOT a.deleted AND a.desired='enabled' AND t.http AND a.configuration->>'websocket'='true' AND w.deleted_at IS NULL AND w.lifecycle_state='active'",args![host]).await?
            .map(|a| (s(&a["id"]).to_owned(), s(&a["tenant_id"]).to_owned(), s(&a["project_id"]).to_owned())))
    }

    /// Whether `tenant` is active (neither suspended nor deleted).
    pub(crate) async fn websocket_workspace_active(&self, tenant: &str) -> Result<bool> {
        let mut tx = self.transaction(false, false).await?;
        let active: Option<bool> = sqlx::query_scalar(
            "SELECT lifecycle_state='active' FROM tenants WHERE id=$1 AND deleted_at IS NULL",
        )
        .bind(tenant)
        .fetch_optional(&mut *tx)
        .await?;
        Ok(active.unwrap_or(false))
    }

    /// The app an execution belongs to, when that app accepts WebSocket
    /// connections: an execution of it may send to them.
    /// Read in the caller's transaction: a second one, beside one holding
    /// the mutation lock, would wait for a connection that the transactions
    /// waiting for the lock may all hold.
    pub(crate) async fn websocket_sender(
        tx: &mut crate::store::Tx,
        execution: &str,
    ) -> Result<Option<String>> {
        use crate::{
            args,
            db::{optional, s},
        };
        Ok(optional(tx,"SELECT a.id FROM apps a WHERE a.configuration->>'websocket'='true' AND a.id=COALESCE((SELECT app_id FROM app_http_attempts WHERE execution_id=$1),(SELECT app_id FROM app_runs WHERE execution_id=$1))",args![execution]).await?
            .map(|a| s(&a["id"]).to_owned()))
    }

    /// Counts `bytes` an app sent a connection against its workspace's
    /// transfer allowance, or refuses them when it has no room.
    pub(crate) async fn websocket_sent(
        &self,
        tenant: &str,
        project: &str,
        bytes: i64,
    ) -> Result<()> {
        // Out of the gateway's lease of the allowance, in memory, as a
        // request's bytes are: a transaction only when the lease is short.
        let key = (tenant.to_owned(), project.to_owned());
        let budgets = &self.gateway.budgets;
        if budgets.spend(&key, bytes) {
            return Ok(());
        }
        if self
            .lease_extend(&key, bytes, bytes.max(crate::lease::LEAST))
            .await
            && budgets.spend(&key, bytes)
        {
            return Ok(());
        }
        Err(crate::db::quota("transfer allowance exhausted"))
    }
}

impl crate::store::Store {
    /// Records connection `id` of `app` as open, among the app's requests.
    /// Public, like the two after it, for tests that stand in for a client.
    #[doc(hidden)]
    pub async fn websocket_opened(&self, id: &str, app: &str, path: &str) -> Result<()> {
        self.websocket_row(id, app, path, None).await
    }

    /// Records a client the app refused, with the status it was refused with.
    #[doc(hidden)]
    pub async fn websocket_refused(
        &self,
        id: &str,
        app: &str,
        path: &str,
        status: StatusCode,
    ) -> Result<()> {
        self.websocket_row(id, app, path, Some(status)).await
    }

    async fn websocket_row(
        &self,
        id: &str,
        app: &str,
        path: &str,
        refused: Option<StatusCode>,
    ) -> Result<()> {
        use crate::{args, db::exec};
        // As for any request, the path without its query.
        let path: String = path
            .split('?')
            .next()
            .unwrap_or("/")
            .chars()
            .take(2048)
            .collect();
        let status = refused
            .map(|status| status.as_u16())
            .filter(|status| (200..=599).contains(status));
        // Per-connection row writes are keyed by unique id and do not contend
        // on the global mutation advisory lock.
        let mut tx = self.transaction(false, false).await?;
        exec(&mut tx,"INSERT INTO app_http_runs(id,tenant_id,project_id,app_id,release_id,method,path,state,http_status,started_at,finished_at,websocket,session_id) SELECT $1,a.tenant_id,a.project_id,a.id,COALESCE(a.active_release_id,a.target_release_id),'GET',$3,CASE WHEN $4 THEN 'failed' ELSE 'running' END,$5::integer,clock_timestamp(),CASE WHEN $4 THEN clock_timestamp() END,'{}'::jsonb,$6 FROM apps a WHERE a.id=$2 AND COALESCE(a.active_release_id,a.target_release_id) IS NOT NULL ON CONFLICT(id) DO NOTHING",args![id,app,path,refused.is_some(),status,self.gateway.session()]).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Finishes connection `id`'s row with what passed over it: messages
    /// and bytes from the client, then messages and bytes to it.
    #[doc(hidden)]
    pub async fn websocket_closed(&self, id: &str, passed: [u64; 4]) -> Result<()> {
        use crate::{args, db::exec};
        let counts = serde_json::json!({"messages_in":passed[0],"bytes_in":passed[1],"messages_out":passed[2],"bytes_out":passed[3]});
        let mut tx = self.transaction(false, false).await?;
        exec(&mut tx,"UPDATE app_http_runs SET state='succeeded',finished_at=clock_timestamp(),websocket=$2 WHERE id=$1 AND websocket IS NOT NULL AND finished_at IS NULL",args![id,counts]).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Finishes, as unknown, the rows of connections this process does not
    /// hold: those a restart closed.
    pub async fn websocket_sweep(&self) -> Result<()> {
        use crate::{
            args,
            db::{exec, rows, s},
        };
        let mut tx = self.transaction(false, false).await?;
        // This process's connections it no longer holds, and those of a
        // session that is gone: another edge's are its own to sweep.
        let open = rows(&mut tx,&format!("SELECT id,session_id IS NOT DISTINCT FROM $1 AS mine FROM app_http_runs WHERE websocket IS NOT NULL AND finished_at IS NULL AND created<now()-interval '1 minute'
            AND (session_id IS NULL OR session_id=$1 OR NOT EXISTS(SELECT 1 FROM gateway_sessions g WHERE g.id=app_http_runs.session_id AND g.seen>clock_timestamp()-interval '{}')) LIMIT 512",crate::gateway::SESSION_DEAD),args![self.gateway.session()]).await?;
        drop(tx);
        let lost: Vec<&str> = {
            let held = self.sockets.lock();
            open.iter()
                .filter(|row| row["mine"] != true || !held.contains_key(s(&row["id"])))
                .map(|row| s(&row["id"]))
                .collect()
        };
        if lost.is_empty() {
            return Ok(());
        }
        let mut tx = self.transaction(false, false).await?;
        exec(&mut tx,"UPDATE app_http_runs SET state='unknown',finished_at=clock_timestamp() WHERE websocket IS NOT NULL AND finished_at IS NULL AND id=ANY(ARRAY(SELECT jsonb_array_elements_text($1)))",args![serde_json::json!(lost)]).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Whether an app accepts WebSocket connections, and those open now.
    pub async fn app_websocket(
        &self,
        p: &crate::model::Principal,
        tenant: &str,
        project: &str,
        app: &str,
    ) -> Result<serde_json::Value> {
        use crate::{args, db::rows};
        let mut tx = self.transaction(false, false).await?;
        Self::project(&mut tx, p, tenant, project, false).await?;
        let found = Self::app_row(&mut tx, tenant, project, app).await?;
        let (open_count, connections) = if self.serves == crate::store::Serves::Control {
            // In split mode, WebSocket connections live on edge processes; read
            // open rows belonging to live gateway sessions from PostgreSQL.
            let connections = rows(
                &mut tx,
                &format!(
                    "SELECT r.id,r.path,r.created AS opened FROM app_http_runs r JOIN gateway_sessions g ON g.id=r.session_id WHERE r.app_id=$1 AND r.websocket IS NOT NULL AND r.finished_at IS NULL AND g.seen>clock_timestamp()-interval '{}' ORDER BY r.created,r.id",
                    crate::gateway::SESSION_DEAD
                ),
                args![app],
            )
            .await?;
            (connections.len(), connections)
        } else {
            let open = self.sockets.list(app);
            let connections = rows(&mut tx,"SELECT id,path,created AS opened FROM app_http_runs WHERE app_id=$1 AND websocket IS NOT NULL AND finished_at IS NULL AND id=ANY(ARRAY(SELECT jsonb_array_elements_text($2))) ORDER BY created,id",args![app,serde_json::json!(open)]).await?;
            (open.len(), connections)
        };
        Ok(
            serde_json::json!({"enabled":found["configuration"]["websocket"]==true,"open":open_count,"connections":connections}),
        )
    }
}

#[cfg(test)]
mod queue_tests {
    use super::*;

    #[tokio::test]
    async fn what_waits_for_a_client_that_does_not_read_is_bounded() {
        let sockets = Sockets::default();
        let mut slow = sockets.open("slow", "app", "tenant", "project").unwrap();
        let mut other = sockets.open("other", "app", "tenant", "project").unwrap();
        let megabyte = || Push::Binary(Bytes::from(vec![0u8; MAX_MESSAGE]));
        // Four megabytes wait for the client that does not read; the fifth
        // is refused at once, not held for it.
        for _ in 0..4 {
            assert!(sockets.push("app", "slow", megabyte()).await);
        }
        let started = std::time::Instant::now();
        assert!(!sockets.push("app", "slow", megabyte()).await);
        assert!(started.elapsed() < Duration::from_secs(1));
        // Another connection of the app still takes what it is sent, and a
        // close is always taken.
        assert!(sockets.push("app", "other", megabyte()).await);
        assert!(sockets.push("app", "other", Push::Close).await);
        // Once the client has been sent some, there is room for as much.
        let sent = slow.recv().await.unwrap();
        sockets.taken("slow", sent.bytes());
        assert!(sockets.push("app", "slow", megabyte()).await);
        assert!(!sockets.push("app", "slow", megabyte()).await);
        // Another app's connection is not this app's to push to.
        assert!(!sockets.push("elsewhere", "other", Push::Close).await);
        assert!(other.recv().await.is_some());
    }

    #[tokio::test]
    async fn an_apps_connections_share_a_bound_too() {
        let sockets = Sockets::default();
        let mut held = Vec::new();
        // Sixteen connections with four megabytes waiting each: the app's
        // whole share.
        for n in 0..17 {
            held.push(
                sockets
                    .open(&format!("c{n}"), "app", "tenant", "project")
                    .unwrap(),
            );
        }
        for n in 0..16 {
            for _ in 0..4 {
                let push = Push::Binary(Bytes::from(vec![0u8; MAX_MESSAGE]));
                assert!(sockets.push("app", &format!("c{n}"), push).await);
            }
        }
        assert!(
            !sockets
                .push("app", "c16", Push::Text("one more".into()))
                .await
        );
        // A connection that closes gives back what waited for it.
        sockets.closed("c0");
        assert!(
            sockets
                .push("app", "c16", Push::Text("one more".into()))
                .await
        );
    }
}
