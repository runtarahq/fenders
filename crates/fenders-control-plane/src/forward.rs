//! Passing a request to the edge that owns its app (E8).
//!
//! Any edge takes any request, a client's on the gateway and a shim's on
//! the run channel, behind one name and a plain TCP balancer. One that is
//! not its app's edge's ([`crate::edges`]) passes it, head and streaming
//! body, to the owner's internal port, and the answer back. Edges reach
//! each other over mutual TLS: each presents the certificate it was
//! registered with, and each checks the other's against its registered pin.
//!
//! A request is passed on once: the owner serves it as its own, or answers
//! that it is not its own any more, and never passes it on again.
//!
//! What is passed goes over one HTTP/2 connection to each owner, kept for
//! as long as it lasts. A WebSocket connection, which HTTP/2 does not carry
//! here, is passed over an HTTP/1.1 connection of its own, upgraded at both
//! ends and joined.
use crate::{
    error::{Error, Result},
    model::digest,
};
use axum::{
    body::Body,
    http::{HeaderValue, Request, Response, StatusCode, header},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// The header that says a request was passed on, and from which listener:
/// `gateway` or `run-channel`. Only the internal port reads it.
pub const FORWARDED: &str = "fenders-forwarded";
/// Internal path prefix for control-plane gate-close RPCs on an edge's mTLS port.
pub const CLOSE_GATE_PREFIX: &str = "/_internal/close-gate/";
/// Header carrying a short-lived Fernet token proving possession of the shared
/// run-channel key (`channel_cipher`) for internal control-to-edge RPCs.
pub const GATE_TOKEN: &str = "fenders-gate-token";
/// How long where an edge is, and its pin, are believed.
const PEER_FRESH: Duration = Duration::from_secs(10);

/// A request that was passed on: whoever serves it does not pass it on
/// again.
#[derive(Clone, Copy, Debug)]
pub struct Forwarded;

/// Which listener a request came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Listener {
    Gateway,
    RunChannel,
    Control,
}

impl Listener {
    fn name(self) -> &'static str {
        match self {
            Self::Gateway => "gateway",
            Self::RunChannel => "run-channel",
            Self::Control => "control",
        }
    }
    pub fn of(value: &str) -> Option<Self> {
        match value {
            "gateway" => Some(Self::Gateway),
            "run-channel" => Some(Self::RunChannel),
            _ => None,
        }
    }
}

/// An edge, as another reaches it.
#[derive(Clone)]
struct Peer {
    endpoint: url::Url,
    pin: String,
}

pub struct Forwarder {
    tls: Arc<rustls::ClientConfig>,
    peers: Mutex<HashMap<String, (Peer, Instant)>>,
    connections: Mutex<HashMap<String, hyper::client::conn::http2::SendRequest<Body>>>,
}

fn peer_host(endpoint: &reqwest::Url) -> Option<String> {
    endpoint
        .host_str()
        .map(|h| h.trim_start_matches('[').trim_end_matches(']').to_owned())
}

impl Forwarder {
    /// Edges are reached with the certificate `cert` and key `key`, and
    /// verified against `ca` and their registered pins.
    pub fn new(ca: &Path, cert: &Path, key: &Path) -> Result<Self> {
        let mut roots = rustls::RootCertStore::empty();
        for certificate in
            rustls_pemfile::certs(&mut std::io::BufReader::new(std::fs::File::open(ca)?))
        {
            roots
                .add(certificate.map_err(|_| Error::invalid("invalid CA certificate"))?)
                .map_err(|_| Error::invalid("invalid CA certificate"))?;
        }
        let chain: Vec<_> =
            rustls_pemfile::certs(&mut std::io::BufReader::new(std::fs::File::open(cert)?))
                .collect::<std::result::Result<_, _>>()
                .map_err(|_| Error::invalid("invalid edge certificate"))?;
        let private =
            rustls_pemfile::private_key(&mut std::io::BufReader::new(std::fs::File::open(key)?))
                .map_err(|_| Error::invalid("invalid edge key"))?
                .ok_or_else(|| Error::invalid("missing edge key"))?;
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error::internal())?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, private)
        .map_err(|_| Error::invalid("invalid edge certificate or key"))?;
        Ok(Self {
            tls: Arc::new(config),
            peers: Mutex::default(),
            connections: Mutex::default(),
        })
    }

    fn known(&self, edge: &str) -> Option<Peer> {
        let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        peers
            .get(edge)
            .filter(|(_, read)| read.elapsed() < PEER_FRESH)
            .map(|(peer, _)| peer.clone())
    }

    fn learn(&self, edge: &str, endpoint: &str, pin: &str) -> Result<Peer> {
        let peer = Peer {
            endpoint: endpoint
                .parse()
                .map_err(|_| Error::invalid("invalid edge endpoint"))?,
            pin: pin.to_owned(),
        };
        self.peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(edge.to_owned(), (peer.clone(), Instant::now()));
        Ok(peer)
    }

    /// A TLS connection to `peer`, its certificate the one it registered.
    async fn connect(
        &self,
        peer: &Peer,
        alpn: &[u8],
    ) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
        let unreachable =
            || Error::new(StatusCode::BAD_GATEWAY, "the app's edge cannot be reached");
        let host = peer_host(&peer.endpoint).ok_or_else(unreachable)?;
        let port = peer.endpoint.port_or_known_default().unwrap_or(443);
        let mut config = (*self.tls).clone();
        config.alpn_protocols = vec![alpn.to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let name =
            rustls::pki_types::ServerName::try_from(host.clone()).map_err(|_| unreachable())?;
        let socket = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::TcpStream::connect((host.as_str(), port)),
        )
        .await
        .map_err(|_| unreachable())?
        .map_err(|_| unreachable())?;
        let _ = socket.set_nodelay(true);
        let tls = tokio::time::timeout(Duration::from_secs(5), connector.connect(name, socket))
            .await
            .map_err(|_| unreachable())?
            .map_err(|_| unreachable())?;
        let leaf = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first())
            .ok_or_else(unreachable)?;
        if digest(leaf.as_ref()) != peer.pin {
            return Err(Error::new(
                StatusCode::BAD_GATEWAY,
                "the app's edge presented a certificate it was not registered with",
            ));
        }
        Ok(tls)
    }

    /// The HTTP/2 connection to `edge` for what comes to `listener`, made
    /// now if there is none. Clients' requests and shims' asks go on
    /// connections of their own: a shim's ask waits long for a request, and
    /// a burst of clients' requests waiting for their apps to start do not
    /// hold up the asks that would start serving them.
    async fn sender(
        &self,
        edge: &str,
        listener: Listener,
        peer: &Peer,
    ) -> Result<hyper::client::conn::http2::SendRequest<Body>> {
        let key = format!("{edge}/{}", listener.name());
        if let Some(sender) = self
            .connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .filter(|sender| !sender.is_closed())
            .cloned()
        {
            return Ok(sender);
        }
        let tls = self.connect(peer, b"h2").await?;
        let (sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .map_err(|_| {
                    Error::new(StatusCode::BAD_GATEWAY, "the app's edge cannot be reached")
                })?;
        tokio::spawn(connection);
        self.connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, sender.clone());
        Ok(sender)
    }
}

/// A body passed on without its empty data frames. A body relayed as it
/// comes may yield them (a chunk that turned out to hold nothing), and an
/// HTTP/2 peer takes many of them for abuse: it ends the connection, and
/// every request on it, with GOAWAY ENHANCE_YOUR_CALM.
struct Solid<B>(B);

impl<B> http_body::Body for Solid<B>
where
    B: http_body::Body<Data = axum::body::Bytes> + Unpin,
{
    type Data = axum::body::Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::result::Result<http_body::Frame<Self::Data>, Self::Error>>>
    {
        loop {
            match std::pin::Pin::new(&mut self.0).poll_frame(context) {
                std::task::Poll::Ready(Some(Ok(frame)))
                    if frame.data_ref().is_some_and(|data| data.is_empty()) => {}
                polled => return polled,
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.0.size_hint()
    }
}

/// The hop-by-hop headers a request or an answer loses when it is passed on.
const HOP: &[header::HeaderName] = &[
    header::CONNECTION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
    header::PROXY_AUTHORIZATION,
];

impl crate::store::Store {
    /// Where edge `edge` is and its pin: kept for a while.
    async fn peer(&self, forwarder: &Forwarder, edge: &str) -> Result<Peer> {
        if let Some(peer) = forwarder.known(edge) {
            return Ok(peer);
        }
        let mut tx = self.transaction(false, false).await?;
        let row = crate::db::optional(
            &mut tx,
            "SELECT endpoint,cert_sha256 FROM edges WHERE id=$1 AND NOT deleted",
            crate::args![edge],
        )
        .await?
        .ok_or_else(|| Error::new(StatusCode::BAD_GATEWAY, "the app's edge is not registered"))?;
        forwarder.learn(
            edge,
            crate::db::s(&row["endpoint"]),
            crate::db::s(&row["cert_sha256"]),
        )
    }

    /// Passes `request`, which came to `listener`, to edge `edge`, and
    /// gives back its answer as it comes. For `Listener::Gateway`, `authority`
    /// must be the already-validated application hostname.
    pub(crate) async fn forward(
        &self,
        edge: &str,
        listener: Listener,
        authority: Option<&str>,
        request: Request<Body>,
    ) -> Result<Response<Body>> {
        let forwarder = self.forwarder.as_ref().ok_or_else(|| {
            Error::new(
                StatusCode::MISDIRECTED_REQUEST,
                "another edge serves this app",
            )
        })?;
        let peer = self.peer(forwarder, edge).await?;
        if listener == Listener::Gateway && crate::websocket::wanted(request.headers()) {
            return self
                .forward_upgrade(forwarder, &peer, listener, authority, request)
                .await;
        }
        let (mut parts, body) = request.into_parts();
        // The validated app hostname goes as the authority: HTTP/2 has no Host.
        let authority = match listener {
            Listener::Gateway => authority.map(str::to_owned),
            Listener::RunChannel | Listener::Control => None,
        }
        .unwrap_or_else(|| peer.endpoint.host_str().unwrap_or("edge").to_owned());
        let target = parts.uri.path_and_query().map_or("/", |p| p.as_str());
        if !target.starts_with('/') {
            return Err(Error::invalid("invalid request target"));
        }
        parts.uri = format!("https://{authority}{target}")
            .parse()
            .map_err(|_| Error::invalid("invalid request target"))?;
        parts.version = axum::http::Version::HTTP_2;
        for name in HOP.iter().chain([&header::HOST]) {
            parts.headers.remove(name);
        }
        parts
            .headers
            .insert(FORWARDED, HeaderValue::from_static(listener.name()));
        // A request the connection never sent (it was closing, or had
        // closed) is sent again on a new one; one that went out is not:
        // nothing is replayed.
        let mut request = Request::from_parts(parts, Body::new(Solid(body)));
        let mut tries = 0;
        let answer = loop {
            tries += 1;
            let mut sender = forwarder.sender(edge, listener, &peer).await?;
            match sender.try_send_request(request).await {
                Ok(answer) => break answer,
                Err(mut failed) => {
                    forwarder
                        .connections
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&format!("{edge}/{}", listener.name()));
                    match failed.take_message() {
                        Some(unsent) if tries < 3 => request = unsent,
                        _ => {
                            return Err(Error::new(
                                StatusCode::BAD_GATEWAY,
                                "the app's edge did not answer",
                            ));
                        }
                    }
                }
            }
        };
        let (mut parts, body) = answer.into_parts();
        for name in HOP {
            parts.headers.remove(name);
        }
        Ok(Response::from_parts(parts, Body::new(Solid(body))))
    }

    /// Passes a WebSocket connection's opening request over an HTTP/1.1
    /// connection of its own, and, once both ends have upgraded, joins them.
    async fn forward_upgrade(
        &self,
        forwarder: &Forwarder,
        peer: &Peer,
        listener: Listener,
        authority: Option<&str>,
        mut request: Request<Body>,
    ) -> Result<Response<Body>> {
        // Validate upgrade handshake headers before opening a fresh TCP+TLS
        // connection to the owning edge.
        let valid_upgrade = request.method() == axum::http::Method::GET
            && request
                .headers()
                .get(header::CONNECTION)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    v.split(',')
                        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
                })
            && request
                .headers()
                .get("sec-websocket-version")
                .and_then(|v| v.to_str().ok())
                == Some("13")
            && request
                .headers()
                .get("sec-websocket-key")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| !v.is_empty());
        if !valid_upgrade {
            return Err(Error::invalid("not a WebSocket request"));
        }
        let client = hyper::upgrade::on(&mut request);
        let tls = forwarder.connect(peer, b"http/1.1").await?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|_| Error::new(StatusCode::BAD_GATEWAY, "the app's edge cannot be reached"))?;
        tokio::spawn(connection.with_upgrades());
        let (mut parts, body) = request.into_parts();
        let target = parts
            .uri
            .path_and_query()
            .map_or("/", |p| p.as_str())
            .to_owned();
        if !target.starts_with('/') {
            return Err(Error::invalid("invalid request target"));
        }
        parts.uri = target
            .parse()
            .map_err(|_| Error::invalid("invalid request target"))?;
        parts.version = axum::http::Version::HTTP_11;
        if let Some(authority) = authority
            && let Ok(host) = HeaderValue::from_str(authority)
        {
            parts.headers.insert(header::HOST, host);
        }
        parts
            .headers
            .insert(FORWARDED, HeaderValue::from_static(listener.name()));
        let mut answer = sender
            .send_request(Request::from_parts(parts, body))
            .await
            .map_err(|_| Error::new(StatusCode::BAD_GATEWAY, "the app's edge did not answer"))?;
        if answer.status() == StatusCode::SWITCHING_PROTOCOLS {
            let owner = hyper::upgrade::on(&mut answer);
            tokio::spawn(async move {
                if let (Ok(client), Ok(owner)) = (client.await, owner.await) {
                    let (mut client, mut owner) = (TokioIo::new(client), TokioIo::new(owner));
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut owner).await;
                }
            });
        }
        let (parts, body) = answer.into_parts();
        Ok(Response::from_parts(parts, Body::new(body)))
    }

    /// Whether a forwarding peer, by the pin of the certificate it showed,
    /// is a registered edge.
    pub(crate) async fn edge_peer(&self, pin: &str) -> Result<()> {
        // Read once every few seconds, not for each request passed on: an
        // edge deleted is refused within them.
        let known = self
            .gateway
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(pin)
            .filter(|(_, read)| read.elapsed() < PEER_REGISTERED)
            .map(|(registered, _)| *registered);
        let registered = match known {
            Some(registered) => registered,
            None => {
                let mut tx = self.transaction(false, false).await?;
                let registered = crate::db::optional(
                    &mut tx,
                    "SELECT id FROM edges WHERE cert_sha256=$1 AND NOT deleted",
                    crate::args![pin],
                )
                .await?
                .is_some();
                let mut peers = self.gateway.peers.lock().unwrap_or_else(|e| e.into_inner());
                if peers.len() >= 4096 {
                    peers.clear();
                }
                peers.insert(pin.to_owned(), (registered, std::time::Instant::now()));
                registered
            }
        };
        registered.then_some(()).ok_or_else(Error::unauthorized)
    }

    /// Issues a short-lived Fernet token authorizing a control-to-edge gate-close
    /// RPC for `app_id`.
    pub(crate) fn issue_close_gate_token(&self, app_id: &str) -> String {
        self.channel_cipher.encrypt(
            serde_json::json!({"kind": "close-gate", "app_id": app_id})
                .to_string()
                .as_bytes(),
        )
    }

    /// Verifies a control-to-edge gate-close token for `app_id` (60s TTL).
    pub(crate) fn verify_close_gate_token(&self, app_id: &str, token: &str) -> bool {
        let Ok(plain) = self.channel_cipher.decrypt_with_ttl(token, 60) else {
            return false;
        };
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(&plain) else {
            return false;
        };
        val["kind"] == "close-gate" && val["app_id"] == app_id
    }

    /// Closes `app_id`'s gate if idle: locally on single-process (`Serves::All`),
    /// or over the owning live edge's mTLS internal RPC in split mode
    /// (`Serves::Control`). Returns `Ok(false)` if a request is in flight/unflushed
    /// or if a live owning edge cannot be reached.
    pub(crate) async fn close_app_gate_if_idle(
        &self,
        tx: &mut crate::store::Tx,
        app_id: &str,
    ) -> Result<bool> {
        if self.serves != crate::store::Serves::Control {
            return Ok(self.gateway.gates.close_if_idle(app_id));
        }
        let row = crate::db::optional(
            tx,
            &format!(
                "SELECT e.id, e.endpoint, e.cert_sha256,
                    (COALESCE(e.seen > clock_timestamp() - interval '{0}', false)
                     OR EXISTS(SELECT 1 FROM gateway_sessions g WHERE g.edge_id = e.id AND g.seen > clock_timestamp() - interval '{0}')) AS live
                 FROM app_edges x JOIN edges e ON e.id = x.edge_id
                 WHERE x.app_id = $1 AND NOT e.deleted",
                crate::gateway::SESSION_DEAD
            ),
            crate::args![app_id],
        )
        .await?;
        let Some(edge) = row else {
            return Ok(true);
        };
        if edge["live"] != true {
            return Ok(true);
        }
        let Some(forwarder) = &self.forwarder else {
            return Ok(false);
        };
        let edge_id = crate::db::s(&edge["id"]);
        let endpoint = crate::db::s(&edge["endpoint"]);
        let pin = crate::db::s(&edge["cert_sha256"]);
        let peer = forwarder.learn(edge_id, endpoint, pin)?;
        let token = self.issue_close_gate_token(app_id);
        let authority = peer.endpoint.host_str().unwrap_or("edge");
        let uri: axum::http::Uri = format!("https://{authority}{CLOSE_GATE_PREFIX}{app_id}")
            .parse()
            .map_err(|_| Error::invalid("invalid app id"))?;
        let build_req = || -> Result<Request<Body>> {
            let mut req = Request::builder()
                .method(axum::http::Method::POST)
                .uri(uri.clone())
                .version(axum::http::Version::HTTP_2)
                .body(Body::empty())
                .map_err(|_| Error::internal())?;
            req.headers_mut().insert(
                axum::http::HeaderName::from_static(GATE_TOKEN),
                HeaderValue::from_str(&token).map_err(|_| Error::internal())?,
            );
            Ok(req)
        };
        let call = async {
            let mut request = build_req()?;
            let mut tries = 0;
            let response = loop {
                tries += 1;
                let mut sender = forwarder.sender(edge_id, Listener::Control, &peer).await?;
                match sender.try_send_request(request).await {
                    Ok(answer) => break answer,
                    Err(mut failed) => {
                        forwarder
                            .connections
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&format!("{edge_id}/{}", Listener::Control.name()));
                        match failed.take_message() {
                            Some(unsent) if tries < 2 => request = unsent,
                            _ => {
                                return Err(Error::new(
                                    StatusCode::BAD_GATEWAY,
                                    "edge gate close failed",
                                ));
                            }
                        }
                    }
                }
            };
            if response.status() != StatusCode::OK {
                return Ok::<_, Error>(false);
            }
            let bytes = http_body_util::BodyExt::collect(response.into_body())
                .await
                .map_err(|_| Error::new(StatusCode::BAD_GATEWAY, "edge gate close read failed"))?
                .to_bytes();
            let body: serde_json::Value = serde_json::from_slice(&bytes)
                .map_err(|_| Error::new(StatusCode::BAD_GATEWAY, "invalid edge gate response"))?;
            Ok(body["closed"] == true)
        };
        match tokio::time::timeout(Duration::from_secs(2), call).await {
            Ok(Ok(closed)) => Ok(closed),
            _ => Ok(false),
        }
    }
}

/// How long what was read of an edge's certificate is believed, as the
/// passing edge receives it.
const PEER_REGISTERED: std::time::Duration = std::time::Duration::from_secs(5);

/// An edge's internal port: what another edge passes on, from a registered
/// edge only, served as the listener it came to would serve it.
pub fn router(state: crate::api::ApiState) -> axum::Router {
    axum::Router::new().fallback(move |request: Request<Body>| {
        let state = state.clone();
        async move {
            use axum::{extract::State, response::IntoResponse};
            let store = state.store.clone();
            let pin = request
                .extensions()
                .get::<fenders_node_protocol::transport::PeerIdentity>()
                .and_then(|identity| identity.0.clone());
            let Some(pin) = pin else {
                return Error::unauthorized().into_response();
            };
            // Authenticated control-to-edge gate-close RPC: requires both a
            // valid mTLS client cert (checked above) and a short-lived Fernet
            // token encrypted under the shared run-channel key (`channel_cipher`).
            if request.method() == axum::http::Method::POST
                && let Some(app_id) = request.uri().path().strip_prefix(CLOSE_GATE_PREFIX)
            {
                let Some(token) = request
                    .headers()
                    .get(GATE_TOKEN)
                    .and_then(|value| value.to_str().ok())
                else {
                    return Error::unauthorized().into_response();
                };
                if !store.verify_close_gate_token(app_id, token) {
                    return Error::unauthorized().into_response();
                }
                let closed = store.gateway.gates.close_if_idle(app_id);
                return axum::Json(serde_json::json!({"closed": closed})).into_response();
            }
            if let Err(error) = store.edge_peer(&pin).await {
                return error.into_response();
            }
            let listener = request
                .headers()
                .get(FORWARDED)
                .and_then(|value| value.to_str().ok())
                .and_then(Listener::of);
            let mut request = request;
            request.extensions_mut().insert(Forwarded);
            // What goes back holds no empty data frame: the passing edge's
            // HTTP/2 would end the connection, and everything on it, for
            // a hundred of them.
            let solid =
                |response: axum::response::Response| response.map(|body| Body::new(Solid(body)));
            solid(match listener {
                Some(Listener::Gateway) => crate::api::gateway_dispatch(State(state), request)
                    .await
                    .into_response(),
                Some(Listener::RunChannel) => crate::run_channel::dispatch(State(store), request)
                    .await
                    .into_response(),
                Some(Listener::Control) | None => Error::missing().into_response(),
            })
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn a_body_passed_on_has_no_empty_data_frame() {
        let (tx, body) = crate::http_exchange::pipe();
        for chunk in ["", "a", "", "", "bc", ""] {
            tx.send(Ok(axum::body::Bytes::from(chunk))).await.unwrap();
        }
        drop(tx);
        let mut solid = Solid(body);
        let mut frames = Vec::new();
        while let Some(frame) = solid.frame().await {
            frames.push(frame.unwrap().into_data().unwrap());
        }
        assert_eq!(frames, vec!["a", "bc"]);
    }

    #[test]
    fn peer_host_strips_ipv6_brackets_for_tls_and_tcp_connect() {
        let ipv6 = reqwest::Url::parse("https://[::1]:9092").unwrap();
        let host = peer_host(&ipv6).unwrap();
        assert_eq!(host, "::1");
        assert!(rustls::pki_types::ServerName::try_from(host).is_ok());
        let dns = reqwest::Url::parse("https://edge-1.internal:9092").unwrap();
        assert_eq!(peer_host(&dns).as_deref(), Some("edge-1.internal"));
    }
}
