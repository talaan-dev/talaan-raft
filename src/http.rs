//! Raft between real servers over HTTP: `POST /raft/{append,vote,snapshot}` with JSON bodies,
//! authenticated by a shared cluster secret (`Authorization: Bearer <secret>`). Serve it on a
//! TLS listener, or on a private network only: the secret travels in every request.

use crate::tls::PeerIdentity;
use crate::{Access, Member, TalaanRaft, TypeConfig};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use openraft::alias::{SnapshotMetaOf, SnapshotOf, VoteOf};
use openraft::errors::{NetworkError, RPCError, ReplicationClosed, StreamingError, Unreachable};
use openraft::network::{RPCOption, RaftNetworkFactory, v2::RaftNetworkV2};
use openraft::raft::{
    AppendEntriesRequest, AppendResult, SnapshotResponse, StreamAppendResult, VoteRequest,
    VoteResponse,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::future::Future;
use std::io::Cursor;
use std::sync::Arc;

#[derive(Serialize, Deserialize)]
struct SnapshotBody {
    vote: VoteOf<TypeConfig>,
    meta: SnapshotMetaOf<TypeConfig>,
    /// The snapshot is JSON already (see store.rs), so it travels as a string.
    data: String,
}

struct Srv {
    raft: TalaanRaft,
    auth: Auth,
    access: Arc<Access>,
    /// Reads a joiner's release before it is added.
    client: reqwest::Client,
}

/// The largest snapshot or AppendEntries batch a member accepts by default. A snapshot is the
/// whole event log in one body; axum's own default (2 MB) refused the snapshot of any real
/// directory, so a member that joined late or fell behind could never catch up. A snapshot is
/// held about three times in memory while it is installed: at this limit that stays inside a
/// 256 MiB pod, and a larger snapshot is refused (413) rather than exhausting memory. Larger
/// directories need a larger limit and more memory until snapshots stream (planned for 0.7.0).
pub const DEFAULT_BODY_LIMIT: usize = 64 * 1024 * 1024;

/// Every other Raft route (votes, membership): small messages only.
pub const SMALL_BODY_LIMIT: usize = 1024 * 1024;

/// How a Raft route admits a request (see [`router_with_auth`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Auth {
    /// The cluster secret, as `Authorization: Bearer`. A client certificate is ignored (`cluster.auth = "secret"`).
    #[default]
    Secret,
    /// A verified member certificate, or the cluster secret: either one is enough (`"both"`).
    Either,
    /// A verified member certificate only; the secret is not read on these routes (`"certs"`).
    Certificate,
}

impl Auth {
    /// The `mode` that `GET /raft/status` reports for this admission.
    pub fn as_str(self) -> &'static str {
        match self {
            Auth::Secret => "secret",
            Auth::Either => "both",
            Auth::Certificate => "certs",
        }
    }
}

/// What the protocol routes check. Built once per router.
pub(crate) struct Gate {
    pub(crate) secret: String,
    pub(crate) auth: Auth,
}

/// Routes to merge into the server's HTTP listener. Snapshots and AppendEntries batches up to
/// [`DEFAULT_BODY_LIMIT`]; the rest up to [`SMALL_BODY_LIMIT`]. The cluster secret is checked
/// from the headers before any body is read. `access` is the member's (`Cluster::access`): a
/// request whose client certificate names a removed or expired member is refused first.
pub fn router(raft: TalaanRaft, secret: String, access: Arc<Access>) -> Router {
    router_with_body_limit(raft, secret, DEFAULT_BODY_LIMIT, access)
}

/// [`router`] with another limit, in bytes, for snapshots and AppendEntries batches.
pub fn router_with_body_limit(
    raft: TalaanRaft,
    secret: String,
    limit: usize,
    access: Arc<Access>,
) -> Router {
    router_with_auth(
        raft,
        secret,
        limit,
        access,
        Auth::Secret,
        crate::release_client(None).expect("a client without a CA always builds"),
    )
}

/// [`router_with_body_limit`] with the admission mode and the client that reads a joiner's release.
/// `auth` decides what the protocol routes and `/raft/status` accept: the secret, a verified member
/// certificate (the `PeerIdentity` request extension), or either. Membership routes
/// (`/raft/members*`) take the secret only, whatever `auth` is: a member certificate never changes
/// membership. `release` comes from `crate::release_client` or `crate::release_client_with_identity`:
/// it must trust the joiner's CA and present this member's certificate, because a TLS listener asks
/// for one. `refuse_revoked` runs first on every route, so an expired or revoked identity never
/// reaches `auth`. In `Either` or `Certificate` mode this router also sets https-only raft URLs for
/// membership changes (`Access::https_only`), at construction: an in-process `add_member` or
/// `set_addresses` made before any such router exists is not covered.
pub fn router_with_auth(
    raft: TalaanRaft,
    secret: String,
    limit: usize,
    access: Arc<Access>,
    auth: Auth,
    release: reqwest::Client,
) -> Router {
    let big = || DefaultBodyLimit::max(limit);
    if auth != Auth::Secret {
        access.require_https();
    }
    let gate = Arc::new(Gate {
        secret: secret.clone(),
        auth,
    });
    let protocol = Router::new()
        .route("/raft/append", post(append).layer(big()))
        .route("/raft/vote", post(vote))
        .route("/raft/prevote", post(pre_vote))
        .route("/raft/snapshot", post(snapshot).layer(big()))
        .route("/raft/status", axum::routing::get(status))
        .route_layer(axum::middleware::from_fn_with_state(gate, require_auth));
    let membership = Router::new()
        .route("/raft/members", post(add_member))
        .route(
            "/raft/members/{id}",
            axum::routing::delete(remove_member).put(set_addresses),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            Arc::new(secret),
            require_bearer,
        ));
    Router::new()
        .merge(protocol)
        .merge(membership)
        // Unauthenticated on purpose: each exposes one fact (the release; whether this member runs a
        // compactor), read before a joiner is a member, so no credential can be sent to it.
        .route("/raft/release", axum::routing::get(release_route))
        .route("/raft/compaction", axum::routing::get(compaction))
        .route_layer(axum::middleware::from_fn_with_state(
            access.clone(),
            crate::access::refuse_revoked,
        ))
        .with_state(Arc::new(Srv {
            raft,
            auth,
            access,
            client: release,
        }))
        .layer(DefaultBodyLimit::max(SMALL_BODY_LIMIT))
}

/// Admits a request on a protocol route by the router's [`Auth`], from its headers and its
/// certificate identity alone, before any extractor reads the body.
pub(crate) async fn require_auth(
    State(gate): State<Arc<Gate>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let by_cert = req.extensions().get::<PeerIdentity>().is_some();
    let ok = match gate.auth {
        Auth::Secret => bearer_ok(&gate.secret, req.headers()),
        Auth::Either => by_cert || bearer_ok(&gate.secret, req.headers()),
        Auth::Certificate => by_cert,
    };
    if !ok {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    next.run(req).await
}

/// Refuses a request without the cluster secret from its headers alone, before any extractor
/// reads (and buffers) the body: an unauthenticated caller can't make a member hold a large body.
pub(crate) async fn require_bearer(
    State(secret): State<Arc<String>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if !bearer_ok(&secret, req.headers()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    next.run(req).await
}

/// The request carries `Authorization: Bearer <secret>` (compared in constant time).
pub(crate) fn bearer_ok(secret: &str, h: &HeaderMap) -> bool {
    let given = h
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    // Constant time: the work depends only on what the caller sent, so response timing reveals
    // neither the secret's bytes nor its length.
    if secret.is_empty() {
        return false;
    }
    let s = secret.as_bytes();
    let diff = given
        .bytes()
        .enumerate()
        .fold(0u8, |acc, (i, b)| acc | (b ^ s[i % s.len()]));
    diff == 0 && given.len() == s.len()
}

// The error is the Response we send anyway.
#[allow(clippy::result_large_err)]
fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, Response> {
    serde_json::from_slice(body)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()).into_response())
}

fn reply<T: Serialize, E: std::fmt::Display>(r: Result<T, E>) -> Response {
    match r {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::SERVICE_UNAVAILABLE, e.to_string()).into_response(),
    }
}

async fn append(State(s): State<Arc<Srv>>, body: Bytes) -> Response {
    let req: AppendEntriesRequest<TypeConfig> = match parse(&body) {
        Ok(r) => r,
        Err(r) => return r,
    };
    // AppendResult has no serde; its hint-free twin does, and both convert with Into.
    reply(
        s.raft
            .append_entries(req)
            .await
            .map(|r| -> StreamAppendResult<TypeConfig> { r.map_err(Into::into) }),
    )
}

async fn pre_vote(State(s): State<Arc<Srv>>, body: Bytes) -> Response {
    let req: VoteRequest<TypeConfig> = match parse(&body) {
        Ok(r) => r,
        Err(r) => return r,
    };
    reply(s.raft.pre_vote(req).await)
}

async fn status(State(s): State<Arc<Srv>>) -> Response {
    let mut st = crate::status(&s.raft);
    st.release = s.access.own_release().map(str::to_string);
    st.mode = Some(s.auth.as_str().to_string());
    Json(st).into_response()
}

/// `POST /raft/members` body.
#[derive(Serialize, Deserialize)]
pub struct AddMember {
    pub id: u64,
    pub member: Member,
    #[serde(default = "yes")]
    pub voter: bool,
}

fn yes() -> bool {
    true
}

fn membership(r: Result<crate::Status, crate::MemberError>) -> Response {
    match r {
        Ok(st) => Json(st).into_response(),
        // 409 with the leader, so a client can retry there.
        Err(e @ crate::MemberError::NotLeader(_)) => {
            (StatusCode::CONFLICT, Json(e)).into_response()
        }
        Err(e) => (StatusCode::UNPROCESSABLE_ENTITY, Json(e)).into_response(),
    }
}

async fn release_route(State(s): State<Arc<Srv>>) -> Json<Option<String>> {
    Json(s.access.own_release().map(str::to_string))
}

/// Whether this member runs a compactor (see `Cluster::with_compactor`).
async fn compaction(State(s): State<Arc<Srv>>) -> Json<bool> {
    Json(s.access.compacts())
}

async fn add_member(State(s): State<Arc<Srv>>, body: Bytes) -> Response {
    let b: AddMember = match parse(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    // The joiner's URL is checked before anything is sent to it. Its release is read before it can
    // join (design 2.11); a joiner that cannot be asked counts as old, and the add is refused.
    if let Err(e) = crate::check_member(&b.member, s.access.https_only()) {
        return membership(Err::<crate::Status, _>(e));
    }
    let release = crate::fetch_release(&s.client, &b.member.raft_url).await;
    s.access.observe_release(b.id, release);
    let compacts = crate::fetch_compacts(&s.client, &b.member.raft_url).await;
    s.access.observe_compacts(b.id, compacts);
    membership(crate::add_member(&s.raft, &s.access, b.id, b.member, b.voter).await)
}

async fn remove_member(
    State(s): State<Arc<Srv>>,
    axum::extract::Path(id): axum::extract::Path<u64>,
) -> Response {
    membership(crate::remove_member(&s.raft, id).await)
}

/// `PUT /raft/members/{id}` with a `Member` body: new addresses for an existing member.
async fn set_addresses(
    State(s): State<Arc<Srv>>,
    axum::extract::Path(id): axum::extract::Path<u64>,
    body: Bytes,
) -> Response {
    let m: Member = match parse(&body) {
        Ok(m) => m,
        Err(r) => return r,
    };
    membership(crate::set_addresses(&s.raft, &s.access, id, m).await)
}

async fn vote(State(s): State<Arc<Srv>>, body: Bytes) -> Response {
    let req: VoteRequest<TypeConfig> = match parse(&body) {
        Ok(r) => r,
        Err(r) => return r,
    };
    reply(s.raft.vote(req).await)
}

async fn snapshot(State(s): State<Arc<Srv>>, body: Bytes) -> Response {
    let b: SnapshotBody = match parse(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let snap = SnapshotOf::<TypeConfig, Cursor<Vec<u8>>> {
        meta: b.meta,
        snapshot: Cursor::new(b.data.into_bytes()),
    };
    reply(s.raft.install_full_snapshot(b.vote, snap).await)
}

/// Sends Raft messages to the other members' `/raft/*` routes.
#[derive(Clone)]
pub struct HttpNetwork {
    client: reqwest::Client,
    secret: String,
}

/// The HTTP client members use to reach each other (and that the server's founder check and
/// `talaan cluster` should use too). With `ca_pem`, it trusts only the certificates in that PEM
/// (one or a bundle), for `https://` raft URLs signed by a private CA; without, the default roots.
pub fn client(ca_pem: Option<&[u8]>) -> Result<reqwest::Client, String> {
    client_builder(ca_pem)?
        .build()
        .map_err(|e| format!("raft HTTP client: {e}"))
}

/// The CA part of [`client`], for callers that set their own timeouts. rustls only; with
/// `ca_pem`, the built-in and system roots are dropped (`tls_certs_only`), so only that CA can
/// vouch for a member.
pub fn client_builder(ca_pem: Option<&[u8]>) -> Result<reqwest::ClientBuilder, String> {
    client_builder_with_identity(ca_pem, None)
}

/// [`client_builder`] that also presents `identity` (a member's certificate chain and key) to a server
/// that asks for a client certificate. `None` presents nothing, as `client_builder` does.
pub fn client_builder_with_identity(
    ca_pem: Option<&[u8]>,
    identity: Option<reqwest::Identity>,
) -> Result<reqwest::ClientBuilder, String> {
    let mut b = reqwest::Client::builder();
    if let Some(pem) = ca_pem {
        let certs =
            reqwest::Certificate::from_pem_bundle(pem).map_err(|e| format!("raft CA: {e}"))?;
        if certs.is_empty() {
            return Err("raft CA: no certificate in the PEM".into());
        }
        b = b.tls_certs_only(certs);
    }
    if let Some(identity) = identity {
        // A redirect would send this member's certificate to another host: refuse every redirect.
        b = b
            .identity(identity)
            .redirect(reqwest::redirect::Policy::none());
    }
    Ok(b)
}

impl HttpNetwork {
    pub fn new(secret: String) -> Self {
        Self::with_ca(secret, None).expect("a client without a CA always builds")
    }

    /// Like `new`, verifying members' `https://` raft URLs against `ca_pem` only.
    pub fn with_ca(secret: String, ca_pem: Option<&[u8]>) -> Result<Self, String> {
        Self::with_identity(secret, ca_pem, None)
    }

    /// Like `with_ca`, presenting `identity` (this member's certificate and key) to the peers that ask for
    /// one. Only the certificate mode needs it; `None` is `with_ca`.
    pub fn with_identity(
        secret: String,
        ca_pem: Option<&[u8]>,
        identity: Option<reqwest::Identity>,
    ) -> Result<Self, String> {
        let client = client_builder_with_identity(ca_pem, identity)?
            .build()
            .map_err(|e| format!("raft HTTP client: {e}"))?;
        Ok(Self { client, secret })
    }
}

pub struct HttpClient {
    net: HttpNetwork,
    base: String,
}

impl RaftNetworkFactory<TypeConfig> for HttpNetwork {
    type Network = HttpClient;

    async fn new_client(&mut self, _target: u64, node: &Member) -> HttpClient {
        HttpClient {
            net: self.clone(),
            base: node.raft_url.trim_end_matches('/').to_string(),
        }
    }
}

enum Fail {
    Down(reqwest::Error),
    Other(String),
}

impl HttpClient {
    async fn call<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        ttl: std::time::Duration,
    ) -> Result<T, Fail> {
        let body = serde_json::to_vec(body).map_err(|e| Fail::Other(e.to_string()))?;
        let size = body.len();
        let r = self
            .net
            .client
            .post(format!("{}/raft/{path}", self.base))
            .bearer_auth(&self.net.secret)
            .header(header::CONTENT_TYPE, "application/json")
            .timeout(ttl)
            .body(body)
            .send()
            .await
            .map_err(Fail::Down)?;
        if !r.status().is_success() {
            let status = r.status();
            if status == StatusCode::PAYLOAD_TOO_LARGE {
                // Otherwise a silent stall: the member never catches up and nothing says why.
                tracing::error!(
                    member = %self.base,
                    route = path,
                    size_mib = size / (1024 * 1024),
                    "a Raft message is larger than that member accepts: raise cluster.max_message_mib \
                     (and the member's memory, about three times the message size) on every member"
                );
            }
            let text = r.text().await.unwrap_or_default();
            return Err(Fail::Other(format!("{status}: {text}")));
        }
        r.json().await.map_err(|e| Fail::Other(e.to_string()))
    }
}

/// An append's timeout: a heartbeat (no entries) keeps openraft's, so the leader notices a dead
/// member as fast as before; an append with entries may take [`crate::APPEND_TIMEOUT_MS`].
fn append_ttl(has_entries: bool, soft: std::time::Duration) -> std::time::Duration {
    if has_entries {
        soft.max(std::time::Duration::from_millis(crate::APPEND_TIMEOUT_MS))
    } else {
        soft
    }
}

fn rpc_err(f: Fail) -> RPCError<TypeConfig> {
    match f {
        Fail::Down(e) => RPCError::Unreachable(Unreachable::new(&e)),
        Fail::Other(m) => RPCError::Network(NetworkError::from_string(m)),
    }
}

impl RaftNetworkV2<TypeConfig> for HttpClient {
    type SnapshotData = Cursor<Vec<u8>>;

    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<AppendResult<TypeConfig>, RPCError<TypeConfig>> {
        let r: StreamAppendResult<TypeConfig> = self
            .call(
                "append",
                &rpc,
                append_ttl(!rpc.entries.is_empty(), option.soft_ttl()),
            )
            .await
            .map_err(rpc_err)?;
        Ok(r.map_err(Into::into))
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        self.call("vote", &rpc, option.soft_ttl())
            .await
            .map_err(rpc_err)
    }

    async fn pre_vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        self.call("prevote", &rpc, option.soft_ttl())
            .await
            .map_err(rpc_err)
    }

    async fn full_snapshot(
        &mut self,
        vote: VoteOf<TypeConfig>,
        snapshot: SnapshotOf<TypeConfig, Cursor<Vec<u8>>>,
        _cancel: impl Future<Output = ReplicationClosed> + Send + 'static,
        option: RPCOption,
    ) -> Result<SnapshotResponse<TypeConfig>, StreamingError<TypeConfig>> {
        let body = SnapshotBody {
            vote,
            meta: snapshot.meta,
            data: String::from_utf8(snapshot.snapshot.into_inner())
                .map_err(|e| StreamingError::Network(NetworkError::new(&e)))?,
        };
        self.call("snapshot", &body, option.soft_ttl())
            .await
            .map_err(|f| match f {
                Fail::Down(e) => StreamingError::Unreachable(Unreachable::new(&e)),
                Fail::Other(m) => StreamingError::Network(NetworkError::from_string(m)),
            })
    }
}

#[cfg(test)]
mod secret_tests {
    use super::*;

    fn with(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, v.parse().unwrap());
        h
    }

    #[test]
    fn bearer_secret_is_checked_exactly() {
        let s = "s3cret-cluster-secret";
        assert!(bearer_ok(s, &with("Bearer s3cret-cluster-secret")));
        for bad in [
            "Bearer s3cret-cluster-secreT",
            "Bearer s3cret-cluster-secre",
            "Bearer s3cret-cluster-secretX",
            "Bearer s3cret-cluster-secrets3cret-cluster-secret",
            "Bearer ",
            "s3cret-cluster-secret",
        ] {
            assert!(!bearer_ok(s, &with(bad)), "{bad}");
        }
        assert!(!bearer_ok(s, &HeaderMap::new()));
        assert!(
            !bearer_ok("", &with("Bearer ")),
            "an empty secret never matches"
        );
    }
}

#[cfg(test)]
mod append_ttl_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn heartbeats_keep_openrafts_ttl_and_appends_wait_longer() {
        // openraft's TTL for both is one heartbeat interval; the client uses its soft TTL (3/4).
        let soft = RPCOption::new(Duration::from_millis(crate::HEARTBEAT_MS)).soft_ttl();
        assert_eq!(soft, Duration::from_millis(75));
        assert_eq!(append_ttl(false, soft), soft, "a heartbeat keeps 75 ms");
        assert_eq!(append_ttl(true, soft), Duration::from_millis(400));
        // Never shorter than what openraft asked for.
        let long = Duration::from_secs(2);
        assert_eq!(append_ttl(true, long), long);
    }
}
