//! Raft between real servers over HTTP: `POST /raft/{append,vote,snapshot}` with JSON bodies,
//! authenticated by a shared cluster secret (`Authorization: Bearer <secret>`). Serve it on a
//! TLS listener, or on a private network only: the secret travels in every request.

use crate::tls::PeerIdentity;
use crate::{Access, Member, TalaanRaft, TypeConfig};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Extension, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use openraft::alias::{LogIdOf, SnapshotMetaOf, SnapshotOf, VoteOf};
use openraft::errors::{NetworkError, RPCError, ReplicationClosed, StreamingError, Unreachable};
use openraft::network::{RPCOption, RaftNetworkFactory, v2::RaftNetworkV2};
use openraft::raft::{
    AppendEntriesRequest, AppendResult, SnapshotResponse, StreamAppendResult, VoteRequest,
    VoteResponse,
};
use openraft::vote::RaftLeaderId;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::BTreeMap;
use std::future::Future;
use std::io::Cursor;
use std::sync::{Arc, Mutex};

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
    /// Held by `append` across `append_entries` and by `snapshot` from before its body is parsed
    /// through its check and install, so an append cannot move the committed log id between them.
    /// While a snapshot installs, appends queue behind it, and the leader's append timeout can
    /// fire; the leader retries. It covers only requests that arrive over HTTP; a member reached
    /// in-process bypasses it.
    log_gate: tokio::sync::Mutex<()>,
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
    pub(crate) access: Arc<Access>,
    /// Forward's rule (`Access::admits_forward`) rather than the peer rule (`Access::admits`).
    pub(crate) forward: bool,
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
        if auth == Auth::Certificate {
            access.require_certificate();
        }
    }
    let gate = Arc::new(Gate {
        secret: secret.clone(),
        auth,
        access: access.clone(),
        forward: false,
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
        .route("/raft/members/{id}/spki", axum::routing::put(rebind_member))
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
            log_gate: tokio::sync::Mutex::new(()),
        }))
        .layer(DefaultBodyLimit::max(SMALL_BODY_LIMIT))
}

/// Admits a request on a protocol route by the router's [`Auth`], from its headers and its
/// certificate identity alone, before any extractor reads the body. In a certificate mode a verified
/// certificate is admitted by `Access::admits` (or `Access::admits_forward` on forward). A certificate that
/// is not admitted is refused with 403, except that `Either` also accepts the bearer.
pub(crate) async fn require_auth(
    State(gate): State<Arc<Gate>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if gate.auth == Auth::Secret {
        if !bearer_ok(&gate.secret, req.headers()) {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        return next.run(req).await;
    }
    let peer = req
        .extensions()
        .get::<PeerIdentity>()
        .map(|p| (p.id, p.spki));
    // The id must be admitted, and the certificate's key must match the record bound to that id.
    // Covers append, vote, prevote, snapshot and forward (all behind this gate).
    let admitted = peer.is_some_and(|(id, spki)| {
        let known = if gate.forward {
            gate.access.admits_forward(id)
        } else {
            gate.access.admits(id)
        };
        known && gate.access.key_matches(id, &spki)
    });
    if admitted {
        return next.run(req).await;
    }
    if gate.auth == Auth::Either && bearer_ok(&gate.secret, req.headers()) {
        return next.run(req).await;
    }
    if peer.is_some() {
        return (
            StatusCode::FORBIDDEN,
            "client certificate is not a member of the cluster",
        )
            .into_response();
    }
    StatusCode::UNAUTHORIZED.into_response()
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

/// Sends `Authorization: Bearer <secret>`, or no header when `secret` is empty (a certificate-only member).
pub(crate) fn with_secret(req: reqwest::RequestBuilder, secret: &str) -> reqwest::RequestBuilder {
    if secret.is_empty() {
        req
    } else {
        req.bearer_auth(secret)
    }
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

/// In a certificate mode (`Either` and `Certificate`), a request with a verified member certificate
/// must carry that member's own id as the sender of the message: the body's leader or candidate.
/// `Secret` mode reads no certificate, so it is unchanged. Membership is checked separately.
// The error is the Response we send anyway.
#[allow(clippy::result_large_err)]
fn sender_is_peer(auth: Auth, peer: Option<&PeerIdentity>, sender: u64) -> Result<(), Response> {
    match peer {
        Some(p) if auth != Auth::Secret && p.id != sender => Err((
            StatusCode::FORBIDDEN,
            format!(
                "client certificate is member {}, but the message is from member {sender}",
                p.id
            ),
        )
            .into_response()),
        _ => Ok(()),
    }
}

async fn append(
    State(s): State<Arc<Srv>>,
    peer: Option<Extension<PeerIdentity>>,
    body: Bytes,
) -> Response {
    let req: AppendEntriesRequest<TypeConfig> = match parse(&body) {
        Ok(r) => r,
        Err(r) => return r,
    };
    if let Err(r) = sender_is_peer(
        s.auth,
        peer.as_ref().map(|p| &p.0),
        *req.vote.leader_id().node_id(),
    ) {
        return r;
    }
    // AppendResult has no serde; its hint-free twin does, and both convert with Into.
    let _gate = s.log_gate.lock().await;
    reply(
        s.raft
            .append_entries(req)
            .await
            .map(|r| -> StreamAppendResult<TypeConfig> { r.map_err(Into::into) }),
    )
}

async fn pre_vote(
    State(s): State<Arc<Srv>>,
    peer: Option<Extension<PeerIdentity>>,
    body: Bytes,
) -> Response {
    let req: VoteRequest<TypeConfig> = match parse(&body) {
        Ok(r) => r,
        Err(r) => return r,
    };
    if let Err(r) = sender_is_peer(
        s.auth,
        peer.as_ref().map(|p| &p.0),
        *req.vote.leader_id().node_id(),
    ) {
        return r;
    }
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

/// The member URL check for the HTTP membership routes: `check_member`, then the refusal of
/// `local://`, which is the in-process test network and is never admitted over HTTP. `Some` is the
/// response to send instead of acting.
fn refuse_http_member(m: &Member, https_only: bool) -> Option<Response> {
    if let Err(e) = crate::check_member(m, https_only) {
        return Some(membership(Err::<crate::Status, _>(e)));
    }
    m.raft_url.starts_with("local://").then(|| {
        (
            StatusCode::BAD_REQUEST,
            "raft_url \"local://\" is the in-process test network and is refused over HTTP",
        )
            .into_response()
    })
}

async fn add_member(State(s): State<Arc<Srv>>, body: Bytes) -> Response {
    let b: AddMember = match parse(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    // The joiner's URL is checked before anything is sent to it. Its release is read before it can
    // join (design 2.11); a joiner that cannot be asked counts as old, and the add is refused.
    if let Some(r) = refuse_http_member(&b.member, s.access.https_only()) {
        return r;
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
    if let Some(r) = refuse_http_member(&m, s.access.https_only()) {
        return r;
    }
    membership(crate::set_addresses(&s.raft, &s.access, id, m).await)
}

/// `PUT /raft/members/{id}/spki` with `{"spki": "sha256/<base64>"}`: rebind the member to a renewed key.
/// On the membership group (cluster secret only), never a certificate route.
async fn rebind_member(
    State(s): State<Arc<Srv>>,
    axum::extract::Path(id): axum::extract::Path<u64>,
    body: Bytes,
) -> Response {
    #[derive(Deserialize)]
    struct Rebind {
        spki: String,
    }
    let b: Rebind = match parse(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    membership(crate::rebind_member(&s.raft, &s.access, id, b.spki).await)
}

async fn vote(
    State(s): State<Arc<Srv>>,
    peer: Option<Extension<PeerIdentity>>,
    body: Bytes,
) -> Response {
    let req: VoteRequest<TypeConfig> = match parse(&body) {
        Ok(r) => r,
        Err(r) => return r,
    };
    if let Err(r) = sender_is_peer(
        s.auth,
        peer.as_ref().map(|p| &p.0),
        *req.vote.leader_id().node_id(),
    ) {
        return r;
    }
    reply(s.raft.vote(req).await)
}

/// Why a snapshot cannot be installed next to this vote and committed log id, or `None` when it
/// can. openraft's `install_full_snapshot` panics on these inputs in release builds too, so they
/// are refused before the call. The vote is not checked for acceptance: both shapes are
/// impossible for a protocol-following leader, so refusing them whatever the vote is safe.
fn inconsistent_snapshot(
    vote: &VoteOf<TypeConfig>,
    meta: &SnapshotMetaOf<TypeConfig>,
    committed: Option<&LogIdOf<TypeConfig>>,
) -> Option<String> {
    // No last log id: openraft returns without installing.
    let last = meta.last_log_id.as_ref()?;
    // Same comparison as openraft: a snapshot no greater than the committed log id is not installed.
    if let Some(c) = committed.filter(|c| last > c && last.index() <= c.index()) {
        return Some(format!(
            "snapshot last log id {last} is greater than the committed log id {c} but not at a greater index"
        ));
    }
    let leader = vote.leader_id().to_committed();
    (last.committed_leader_id() > &leader)
        .then(|| format!("snapshot last log id {last} is beyond the leadership of vote {vote}"))
}

/// Test hook: milliseconds each snapshot install waits inside the append gate. Zero in production.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub static INSTALL_DELAY_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Test hook: microseconds the last snapshot install held the append gate.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub static LAST_SNAPSHOT_HOLD_MICROS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Test-only pause point in `snapshot`: after its check and before the install, it signals
/// `reached` and waits for `release`. Set by a unit test, and only ever set by that test.
#[cfg(test)]
pub(crate) static SNAPSHOT_WINDOW: std::sync::Mutex<
    Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
> = std::sync::Mutex::new(None);

async fn snapshot(
    State(s): State<Arc<Srv>>,
    peer: Option<Extension<PeerIdentity>>,
    body: Bytes,
) -> Response {
    // Taken before the body is parsed, so a queued request holds its raw bytes (already buffered by
    // the Bytes extractor, up to the body limit) but not a parsed copy. Waiters are not bounded; the
    // route layer has already admitted each request, so only authenticated members can queue.
    let _gate = s.log_gate.lock().await;
    #[cfg(feature = "test-hooks")]
    let held = std::time::Instant::now();
    let b: SnapshotBody = match parse(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    if let Err(r) = sender_is_peer(
        s.auth,
        peer.as_ref().map(|p| &p.0),
        *b.vote.leader_id().node_id(),
    ) {
        return r;
    }
    // One read of RaftCore gives the vote and the committed log id together. Both are read from
    // RaftCore, not the metrics watch, which can lag behind it.
    let (current, committed) = match s
        .raft
        .with_raft_state(|st| (*st.vote_ref(), st.local_committed().cloned()))
        .await
    {
        Ok(v) => v,
        Err(e) => return (StatusCode::SERVICE_UNAVAILABLE, e.to_string()).into_response(),
    };
    // openraft accepts a vote at or above its current one, and only an accepted vote reaches the
    // install asserts. A lower vote passes through, so openraft replies with the higher vote and a
    // deposed leader steps down.
    if b.vote >= current {
        if !b.vote.is_committed() {
            let why = "vote is not committed".to_string();
            tracing::warn!("refusing snapshot: {why}");
            return (StatusCode::UNPROCESSABLE_ENTITY, why).into_response();
        }
        if let Some(why) = inconsistent_snapshot(&b.vote, &b.meta, committed.as_ref()) {
            tracing::warn!("refusing snapshot: {why}");
            return (StatusCode::UNPROCESSABLE_ENTITY, why).into_response();
        }
        // A compacted member cannot take a format 1 or 2 snapshot: install would refuse it as a fatal
        // error. Refuse here (422) and keep the member running. Install keeps the same check, since
        // the cut can land after this read. `Access::scanned` reads 0 when no store scan point is set,
        // so this precheck can be weaker than install's check; install is the backstop.
        if s.access.scanned() > 0 {
            let refused = match crate::store::body_format(b.data.as_bytes()) {
                Ok(f) if f >= 3 => None,
                Ok(f) => Some(format!(
                    "format {f} snapshot refused: this member's history is cut, so it needs format 3"
                )),
                Err(e) => Some(format!("snapshot body does not decode: {e}")),
            };
            if let Some(why) = refused {
                tracing::warn!("refusing snapshot: {why}");
                return (StatusCode::UNPROCESSABLE_ENTITY, why).into_response();
            }
        }
    }
    let snap = SnapshotOf::<TypeConfig, Cursor<Vec<u8>>> {
        meta: b.meta,
        snapshot: Cursor::new(b.data.into_bytes()),
    };
    #[cfg(test)]
    {
        let window = SNAPSHOT_WINDOW.lock().unwrap().clone();
        if let Some((reached, release)) = window {
            reached.notify_one();
            release.notified().await;
        }
    }
    #[cfg(feature = "test-hooks")]
    {
        let delay = INSTALL_DELAY_MS.load(std::sync::atomic::Ordering::SeqCst);
        if delay > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        }
    }
    let r = s.raft.install_full_snapshot(b.vote, snap).await;
    #[cfg(feature = "test-hooks")]
    LAST_SNAPSHOT_HOLD_MICROS.store(
        held.elapsed().as_micros() as u64,
        std::sync::atomic::Ordering::SeqCst,
    );
    reply(r)
}

/// Sends Raft messages to the other members' `/raft/*` routes.
#[derive(Clone)]
pub struct HttpNetwork {
    client: reqwest::Client,
    secret: String,
    /// Pinned mode: one client per member (see [`PinnedClients`]).
    pinned: PinnedClients,
}

/// Pinned clients by `(member id, URL, forward)`.
type ClientCache = BTreeMap<(u64, String, bool), reqwest::Client>;

/// What a pinned client is built from (`with_identity_pinned`), and the clients built so far, by
/// `(member id, URL, forward)`. A client dials one member at one address: its verifier requires that
/// member's id in the leaf (`client_builder_pinned_for`). `forward` adds the forwarder's timeouts.
#[derive(Clone, Default)]
pub(crate) struct PinnedClients {
    setup: Option<Arc<PinnedSetup>>,
    clients: Arc<Mutex<ClientCache>>,
}

struct PinnedSetup {
    ca_pem: Vec<u8>,
    pins: Vec<String>,
    identity_pem: Option<Vec<u8>>,
}

impl PinnedClients {
    /// Pinned mode when `pins` is non-empty; otherwise `None` clients (the shared client is used).
    pub(crate) fn new(ca_pem: &[u8], pins: &[String], identity_pem: Option<&[u8]>) -> Self {
        let setup = (!pins.is_empty()).then(|| {
            Arc::new(PinnedSetup {
                ca_pem: ca_pem.to_vec(),
                pins: pins.to_vec(),
                identity_pem: identity_pem.map(<[u8]>::to_vec),
            })
        });
        Self {
            setup,
            clients: Arc::default(),
        }
    }

    /// The client for member `id` at `url`: the shared `base` when not pinned. Pinned mode builds one per
    /// `(id, url, forward)` and drops this id's clients at other addresses.
    pub(crate) fn client(
        &self,
        base: &reqwest::Client,
        id: u64,
        url: &str,
        forward: bool,
    ) -> reqwest::Client {
        let Some(setup) = &self.setup else {
            return base.clone();
        };
        let mut clients = self.clients.lock().unwrap();
        let key = (id, url.to_string(), forward);
        if let Some(c) = clients.get(&key) {
            return c.clone();
        }
        // Built from the same inputs `with_identity_pinned` checked, so this does not fail.
        let mut b = client_builder_pinned_for(
            &setup.ca_pem,
            &setup.pins,
            setup.identity_pem.as_deref(),
            Some(id),
        )
        .expect("pinned client inputs were checked at construction");
        if forward {
            b = b
                .connect_timeout(std::time::Duration::from_secs(2))
                .pool_max_idle_per_host(0);
        }
        let c = b
            .build()
            .expect("pinned client inputs were checked at construction");
        clients.retain(|(other, _, f), _| *other != id || *f != forward);
        clients.insert(key, c.clone());
        c
    }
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

/// [`client_builder_with_identity`] that also requires a pinned member intermediate. With `pins`
/// empty it is exactly `client_builder_with_identity`. Otherwise the server chain must be valid to
/// `ca_pem` (as before) and must also present, among its intermediates, a certificate whose SPKI pin
/// is in `pins` (`sha256/<base64>`, the form `Status::accepted_member_spki` uses). A server leaf
/// issued straight from the root has no such intermediate and is refused. `identity_pem` is the
/// member's certificate chain followed by its key, PEM; `None` presents nothing.
pub fn client_builder_pinned(
    ca_pem: &[u8],
    pins: &[String],
    identity_pem: Option<&[u8]>,
) -> Result<reqwest::ClientBuilder, String> {
    client_builder_pinned_for(ca_pem, pins, identity_pem, None)
}

/// [`client_builder_pinned`] for a client that dials member `expected`: with `Some(id)`, the server leaf's
/// only URI SAN must name member `id` (`urn:talaan:<cluster>:member:<id>`), so a certificate for another
/// member served at this member's address is refused. `None` checks no id.
pub fn client_builder_pinned_for(
    ca_pem: &[u8],
    pins: &[String],
    identity_pem: Option<&[u8]>,
    expected: Option<u64>,
) -> Result<reqwest::ClientBuilder, String> {
    use rustls::pki_types::pem::PemObject;
    if pins.is_empty() {
        let identity = identity_pem
            .map(reqwest::Identity::from_pem)
            .transpose()
            .map_err(|e| format!("raft identity: {e}"))?;
        return client_builder_with_identity(Some(ca_pem), identity);
    }
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(ca_pem) {
        roots
            .add(cert.map_err(|e| format!("raft CA: {e}"))?)
            .map_err(|e| format!("raft CA: {e}"))?;
    }
    if roots.is_empty() {
        return Err("raft CA: no certificate in the PEM".into());
    }
    let inner = rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|e| format!("raft CA: {e}"))?;
    let verifier = Arc::new(PinnedVerifier {
        inner,
        pins: pins.to_vec(),
        expected,
    });
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("raft TLS: {e}"))?
    .dangerous()
    .with_custom_certificate_verifier(verifier);
    let config = match identity_pem {
        None => builder.with_no_client_auth(),
        Some(pem) => {
            let chain = rustls::pki_types::CertificateDer::pem_slice_iter(pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("raft identity: {e}"))?;
            let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(pem)
                .map_err(|e| format!("raft identity: {e}"))?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| format!("raft identity: {e}"))?
        }
    };
    let mut b = reqwest::Client::builder().tls_backend_preconfigured(config);
    if identity_pem.is_some() {
        // As `client_builder_with_identity`: a redirect would send this member's certificate elsewhere.
        b = b.redirect(reqwest::redirect::Policy::none());
    }
    Ok(b)
}

/// The chain check through a pinned intermediate: the server's leaf must be signed by an intermediate the
/// server presents whose SPKI pin is in `pins`.
#[derive(Debug)]
struct PinnedVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    pins: Vec<String>,
    /// The member the client dials: the leaf's URI SAN must name it (`None`: no id check).
    expected: Option<u64>,
}

impl rustls::client::danger::ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // The signer is chosen by signature: a presented intermediate counts only if it is pinned and
        // its key verifies the leaf. The chain is then checked from that intermediate alone, so a copy of
        // a pinned certificate presented beside a leaf it did not sign cannot stand in for it.
        for pinned in intermediates
            .iter()
            .filter(|c| crate::tls::spki_pin(c.as_ref()).is_some_and(|p| self.pins.contains(&p)))
        {
            if !crate::tls::signed_by(end_entity.as_ref(), pinned.as_ref()) {
                continue;
            }
            if let Ok(verified) = self.inner.verify_server_cert(
                end_entity,
                std::slice::from_ref(pinned),
                server_name,
                ocsp,
                now,
            ) {
                // The chain says who signed the leaf; this says which member the leaf is. A certificate
                // for another member, served at this member's address, is refused.
                if let Some(id) = self.expected
                    && crate::tls::member_uri_id(end_entity.as_ref()) != Some(id)
                {
                    return Err(rustls::Error::General(format!(
                        "server certificate is not member {id}'s"
                    )));
                }
                return Ok(verified);
            }
        }
        Err(rustls::Error::General(
            "server certificate is not signed by a pinned member intermediate".into(),
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

impl HttpNetwork {
    /// An empty secret sends no Authorization header (for certificate-only members).
    pub fn new(secret: String) -> Self {
        Self::with_ca(secret, None).expect("a client without a CA always builds")
    }

    /// Like `new`, verifying members' `https://` raft URLs against `ca_pem` only. An empty secret
    /// sends no Authorization header (for certificate-only members).
    pub fn with_ca(secret: String, ca_pem: Option<&[u8]>) -> Result<Self, String> {
        Self::with_identity(secret, ca_pem, None)
    }

    /// Like `with_identity`, but the server chain must also pass a pinned member intermediate (see
    /// [`client_builder_pinned`]). `pins` empty is `with_identity`. `identity_pem` is the certificate chain
    /// and key, PEM. An empty secret sends no Authorization header.
    pub fn with_identity_pinned(
        secret: String,
        ca_pem: &[u8],
        pins: &[String],
        identity_pem: Option<&[u8]>,
    ) -> Result<Self, String> {
        // Build once now, so a bad CA, pin or identity is refused at start (the per-member clients use the
        // same inputs with the member id added).
        let client = client_builder_pinned(ca_pem, pins, identity_pem)?
            .build()
            .map_err(|e| format!("raft HTTP client: {e}"))?;
        Ok(Self {
            client,
            secret,
            pinned: PinnedClients::new(ca_pem, pins, identity_pem),
        })
    }

    /// Like `with_ca`, presenting `identity` (this member's certificate and key) to the peers that ask for
    /// one. Only the certificate mode needs it; `None` is `with_ca`. An empty secret sends no
    /// Authorization header (for certificate-only members).
    pub fn with_identity(
        secret: String,
        ca_pem: Option<&[u8]>,
        identity: Option<reqwest::Identity>,
    ) -> Result<Self, String> {
        let client = client_builder_with_identity(ca_pem, identity)?
            .build()
            .map_err(|e| format!("raft HTTP client: {e}"))?;
        Ok(Self {
            client,
            secret,
            pinned: PinnedClients::default(),
        })
    }
}

pub struct HttpClient {
    net: HttpNetwork,
    base: String,
    client: reqwest::Client,
}

impl RaftNetworkFactory<TypeConfig> for HttpNetwork {
    type Network = HttpClient;

    async fn new_client(&mut self, target: u64, node: &Member) -> HttpClient {
        let base = node.raft_url.trim_end_matches('/').to_string();
        HttpClient {
            client: self.pinned.client(&self.client, target, &base, false),
            net: self.clone(),
            base,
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
        let req = self.client.post(format!("{}/raft/{path}", self.base));
        let r = with_secret(req, &self.net.secret)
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

    const T: std::time::Duration = std::time::Duration::from_secs(10);

    /// A listener that answers every request `200 null` and returns each request head (the body is read
    /// in full first, so the client sees a clean answer). Returns its base URL and the heads.
    async fn recorder() -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let heads = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = heads.clone();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if tcp.read_exact(&mut byte).await.is_err() {
                        break;
                    }
                    head.push(byte[0]);
                }
                let text = String::from_utf8_lossy(&head).into_owned();
                let len: usize = text
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse().unwrap())
                    })
                    .unwrap_or(0);
                let mut body = vec![0u8; len];
                let _ = tcp.read_exact(&mut body).await;
                log.lock().unwrap().push(text);
                let _ = tcp
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnull")
                    .await;
            }
        });
        (url, heads)
    }

    /// The values of the Authorization headers in a recorded request head.
    fn authorization_values(head: &str) -> Vec<&str> {
        head.lines()
            .filter(|l| l.to_ascii_lowercase().starts_with("authorization:"))
            .map(|l| l["authorization:".len()..].trim())
            .collect()
    }

    /// One Raft RPC (`vote`) from an `HttpNetwork` holding `secret`, to a recorder. Returns the head.
    async fn one_rpc_head(secret: &str) -> String {
        let (url, heads) = recorder().await;
        let mut net = HttpNetwork::new(secret.to_string());
        let member = Member {
            raft_url: url,
            ldap_url: String::new(),
            api_url: String::new(),

            spki: None,
        };
        let client = net.new_client(2, &member).await;
        match client
            .call::<_, serde_json::Value>("vote", &serde_json::json!({}), T)
            .await
        {
            Ok(_) => {}
            Err(Fail::Down(e)) => panic!("the recorder is down: {e}"),
            Err(Fail::Other(m)) => panic!("the RPC failed: {m}"),
        }
        let heads = heads.lock().unwrap();
        assert_eq!(heads.len(), 1, "one RPC, one request");
        heads[0].clone()
    }

    #[tokio::test]
    async fn an_rpc_sends_the_bearer_only_when_there_is_a_secret() {
        let none = tokio::time::timeout(T, one_rpc_head(""))
            .await
            .expect("timed out");
        assert!(
            authorization_values(&none).is_empty(),
            "an empty secret sends no Authorization header: {none}"
        );
        let some = tokio::time::timeout(T, one_rpc_head("s"))
            .await
            .expect("timed out");
        assert_eq!(authorization_values(&some), ["Bearer s"], "{some}");
    }

    /// Serves `app` on a local port and returns its base URL.
    async fn serve(app: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        url
    }

    /// Sends `POST /x` with each Authorization header in `headers` (`None`: no header) and returns the
    /// status codes, in order.
    async fn statuses(base: &str, headers: &[Option<&str>]) -> Vec<u16> {
        let http = reqwest::Client::new();
        let mut out = Vec::new();
        for h in headers {
            let mut r = http.post(format!("{base}/x")).body("{}");
            if let Some(v) = h {
                r = r.header(header::AUTHORIZATION, *v);
            }
            out.push(r.send().await.unwrap().status().as_u16());
        }
        out
    }

    /// Requests that must be refused when no secret is configured, whatever they carry.
    const NO_BEARER: [Option<&str>; 4] = [None, Some("Bearer "), Some("Bearer"), Some("Bearer x")];

    #[tokio::test]
    async fn an_empty_secret_admits_no_bearer_in_secret_mode() {
        use axum::{middleware::from_fn_with_state, routing::post};
        tokio::time::timeout(T, async {
            let ok = || async { "ok" };
            // The positive control: with a secret, the right bearer is admitted.
            let gate = |secret: &str, auth: Auth| {
                let gate = Arc::new(Gate {
                    secret: secret.to_string(),
                    auth,
                    access: Arc::new(Access::new(1)),
                    forward: false,
                });
                axum::Router::new()
                    .route("/x", post(ok))
                    .route_layer(from_fn_with_state(gate, require_auth))
            };
            let control = serve(gate("s", Auth::Secret)).await;
            assert_eq!(statuses(&control, &[Some("Bearer s")]).await, [200u16]);
            for auth in [Auth::Secret, Auth::Either] {
                let base = serve(gate("", auth)).await;
                assert_eq!(statuses(&base, &NO_BEARER).await, [401u16; 4], "{auth:?}");
            }
            let bearer = axum::Router::new()
                .route("/x", post(ok))
                .route_layer(from_fn_with_state(Arc::new(String::new()), require_bearer));
            let base = serve(bearer).await;
            assert_eq!(
                statuses(&base, &NO_BEARER).await,
                [401u16; 4],
                "require_bearer"
            );
        })
        .await
        .expect("timed out");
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

#[cfg(test)]
mod window_tests {
    //! The check-to-install window in `snapshot`: an append that lands there must not change the
    //! committed log id that the check read. Runs only in this crate's unit-test build, where
    //! `SNAPSHOT_WINDOW` exists.

    use super::SNAPSHOT_WINDOW;
    use crate::{Cluster, Member, TalaanRaft, local::LocalNetwork};
    use openraft::alias::{LogIdOf, SnapshotMetaOf, VoteOf};
    use openraft::impls::leader_id_std::LeaderId;
    use openraft::rt::WatchReceiver;
    use openraft::vote::RaftLeaderId;
    use openraft::{LogId, Vote};
    use serde::Serialize;
    use std::collections::BTreeMap;
    use std::io::Cursor;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use talaan_core::Directory;
    use tokio::sync::Notify;

    const SECRET: &str = "s3cret-snapshot-window";
    const SUFFIX: &str = "dc=example,dc=org";

    #[derive(Serialize)]
    struct Body {
        vote: VoteOf<crate::TypeConfig>,
        meta: SnapshotMetaOf<crate::TypeConfig>,
        data: String,
    }

    #[derive(Serialize)]
    struct AppendBody {
        vote: VoteOf<crate::TypeConfig>,
        prev_log_id: Option<LogIdOf<crate::TypeConfig>>,
        entries: Vec<openraft::alias::EntryOf<crate::TypeConfig>>,
        leader_commit: Option<LogIdOf<crate::TypeConfig>>,
    }

    fn lid(term: u64, index: u64) -> LogIdOf<crate::TypeConfig> {
        LogId::new(LeaderId::new(term, 1).to_committed(), index)
    }

    fn member(id: u64) -> Member {
        Member {
            raft_url: format!("local://{id}"),
            ldap_url: format!("ldap://n{id}:389"),
            api_url: format!("http://n{id}:8080"),

            spki: None,
        }
    }

    fn directory(cluster: &Cluster, tmp: &std::path::Path) -> Arc<Directory> {
        let store = talaan_store_redb::RedbStore::open(&tmp.join("talaan.redb")).unwrap();
        Arc::new(
            Directory::new(
                Arc::new(store),
                vec![],
                SUFFIX,
                "cn=admin,dc=example,dc=org",
                "pw",
            )
            .unwrap()
            .with_consensus(cluster.consensus()),
        )
    }

    async fn serve(raft: &TalaanRaft, cluster: &Cluster) -> String {
        let app = super::router(raft.clone(), SECRET.to_string(), cluster.access());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    async fn post<T: Serialize>(base: &str, path: &str, body: &T) -> (reqwest::StatusCode, String) {
        let resp = reqwest::Client::new()
            .post(format!("{base}{path}"))
            .bearer_auth(SECRET)
            .json(body)
            .send()
            .await
            .unwrap();
        (resp.status(), resp.text().await.unwrap())
    }

    /// Member 1 leads a one-member cluster and has built a snapshot.
    async fn leader_with_snapshot(
        tmp: &std::path::Path,
    ) -> (
        Cluster,
        TalaanRaft,
        openraft::alias::SnapshotOf<crate::TypeConfig, Cursor<Vec<u8>>>,
    ) {
        let cluster = Cluster::new(1).with_release("0.7.0", "0.7.0");
        let net = LocalNetwork::default();
        let raft = cluster
            .start(directory(&cluster, tmp), tmp, net.clone())
            .await
            .unwrap();
        net.add(1, raft.clone());
        cluster
            .form(BTreeMap::from([(1, member(1))]))
            .await
            .unwrap();
        let start = Instant::now();
        while crate::status(&raft).leader != Some(1) {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "no leader elected"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        raft.trigger().snapshot().await.unwrap();
        let snap = loop {
            if let Some(s) = raft.get_snapshot().await.unwrap() {
                break s;
            }
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "no snapshot built"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        (cluster, raft, snap)
    }

    /// An append that lands between `snapshot`'s check and its install must wait for the install:
    /// the check read the committed log id before the append, so an append that committed index 1
    /// first would make the install assert (the snapshot is at index 1 with a later term).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_append_in_the_window_waits_for_the_install() {
        let tmp_a = tempfile::tempdir().unwrap();
        let (_cluster_a, raft_a, snap) = leader_with_snapshot(tmp_a.path()).await;
        let term = raft_a.metrics().borrow_watched().vote.leader_id().term();
        let data = String::from_utf8(snap.snapshot.into_inner()).unwrap();

        let tmp_b = tempfile::tempdir().unwrap();
        let cluster_b = Cluster::new(2).with_release("0.7.0", "0.7.0");
        let raft_b = cluster_b
            .start(
                directory(&cluster_b, tmp_b.path()),
                tmp_b.path(),
                LocalNetwork::default(),
            )
            .await
            .unwrap();
        let base_b = serve(&raft_b, &cluster_b).await;

        // The snapshot is at index 1 of term T+1, under the committed vote T+1. The append carries
        // the blank entry (T, 1) and commits it. Installed over a committed (T, 1), the snapshot
        // would be greater at the same index.
        let vote_snap: VoteOf<crate::TypeConfig> = Vote::new_committed(term + 1, 1);
        let vote_append: VoteOf<crate::TypeConfig> = Vote::new_committed(term, 1);
        let mut meta = snap.meta.clone();
        meta.last_log_id = Some(lid(term + 1, 1));
        let snap_body = Body {
            vote: vote_snap,
            meta,
            data,
        };
        let append_body = AppendBody {
            vote: vote_append,
            prev_log_id: None,
            entries: vec![openraft::Entry {
                log_id: lid(term, 1),
                payload: openraft::EntryPayload::Blank,
            }],
            leader_commit: Some(lid(term, 1)),
        };

        let reached = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        *SNAPSHOT_WINDOW.lock().unwrap() = Some((reached.clone(), release.clone()));

        let snap_task = {
            let base = base_b.clone();
            tokio::spawn(async move { post(&base, "/raft/snapshot", &snap_body).await })
        };
        tokio::time::timeout(Duration::from_secs(20), reached.notified())
            .await
            .expect("the snapshot never reached its window");

        let mut append_task = {
            let base = base_b.clone();
            tokio::spawn(async move { post(&base, "/raft/append", &append_body).await })
        };
        // With the gate, the append waits for the install. Finishing here means it ran in the
        // window, which is the failure this test exists to catch.
        if tokio::time::timeout(Duration::from_millis(800), &mut append_task)
            .await
            .is_ok()
        {
            panic!("the append ran inside the snapshot's check-to-install window");
        }

        release.notify_one();
        *SNAPSHOT_WINDOW.lock().unwrap() = None;

        let (snap_status, snap_text) = tokio::time::timeout(Duration::from_secs(20), snap_task)
            .await
            .expect("the snapshot did not finish after release")
            .unwrap();
        assert_eq!(snap_status, reqwest::StatusCode::OK, "{snap_text}");
        let running = raft_b.metrics().borrow_watched().clone().running_state;
        assert!(running.is_ok(), "{running:?}");

        let (append_status, append_text) =
            tokio::time::timeout(Duration::from_secs(20), append_task)
                .await
                .expect("the append did not finish after the install")
                .unwrap();
        assert_eq!(append_status, reqwest::StatusCode::OK, "{append_text}");
    }
}
