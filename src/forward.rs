//! Write forwarding over the Raft port: a follower sends a write it cannot apply to the leader
//! (`POST /raft/forward`), the leader runs it with `Directory::apply_forwarded`, and the follower
//! returns the leader's answer.
//!
//! Retries are only safe when the leader certainly did not run the write:
//! - the connection was refused (nothing was sent), or
//! - the answer was "not the leader" (a Referral or a 409).
//!
//! Anything after the request was sent without an answer (a timeout, a reset) is ambiguous: the
//! write may or may not have been applied, so it is reported as such and never retried. Every
//! request uses a fresh connection, so a dead leader shows up as "refused" rather than as a broken
//! pooled connection.

use crate::{Access, Cluster, status};
use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, Instant};
use talaan_core::{DirError, Directory, Forwarder, Principal, WriteOp, WriteResult};

/// How long one forwarded write may take on the leader.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a follower keeps looking for a reachable leader.
const FIND_LEADER: Duration = Duration::from_secs(3);
/// Retries after a clean rejection (refused, or "not the leader").
const MAX_TRIES: usize = 3;

#[derive(Serialize, Deserialize)]
struct ForwardBody {
    who: Principal,
    op: WriteOp,
}

/// The follower side: implements core's `Forwarder` over HTTP(S) to the leader's raft_url.
pub struct HttpForwarder {
    cluster: Cluster,
    client: reqwest::Client,
    secret: String,
}

impl HttpForwarder {
    /// `ca_pem`: as for `HttpNetwork::with_ca` (https:// raft URLs verified against it only). An empty
    /// secret sends no Authorization header (for certificate-only members).
    pub fn new(cluster: Cluster, secret: String, ca_pem: Option<&[u8]>) -> Result<Self, String> {
        Self::with_identity(cluster, secret, ca_pem, None)
    }

    /// Like `with_identity`, but the leader's chain must also pass a pinned member intermediate (see
    /// `http::client_builder_pinned`). `pins` empty is `with_identity`. `identity_pem` is the certificate chain
    /// and key, PEM. An empty secret sends no Authorization header.
    pub fn with_identity_pinned(
        cluster: Cluster,
        secret: String,
        ca_pem: &[u8],
        pins: &[String],
        identity_pem: Option<&[u8]>,
    ) -> Result<Self, String> {
        let client = crate::http::client_builder_pinned(ca_pem, pins, identity_pem)?
            .connect_timeout(Duration::from_secs(2))
            .pool_max_idle_per_host(0)
            .build()
            .map_err(|e| format!("raft forward client: {e}"))?;
        Ok(Self {
            cluster,
            client,
            secret,
        })
    }

    /// Like `new`, presenting `identity` (this member's certificate and key) to the leader when it asks.
    /// An empty secret sends no Authorization header (for certificate-only members).
    pub fn with_identity(
        cluster: Cluster,
        secret: String,
        ca_pem: Option<&[u8]>,
        identity: Option<reqwest::Identity>,
    ) -> Result<Self, String> {
        let client = crate::http::client_builder_with_identity(ca_pem, identity)?
            .connect_timeout(Duration::from_secs(2))
            .pool_max_idle_per_host(0)
            .build()
            .map_err(|e| format!("raft forward client: {e}"))?;
        Ok(Self {
            cluster,
            client,
            secret,
        })
    }

    async fn forward_async(
        &self,
        who: &Principal,
        op: WriteOp,
    ) -> Result<(WriteResult, u64), DirError> {
        let raft = self
            .cluster
            .raft()
            .ok_or_else(|| DirError::Unavailable("cluster not started".into()))?
            .clone();
        let body = ForwardBody {
            who: who.clone(),
            op,
        };
        let start = Instant::now();
        let mut tries = 0;
        loop {
            // The leader as this member sees it now (it may change between tries).
            let st = status(&raft);
            // A revoked leader is not sent to: a write to it would hand over this member's data.
            let access = self.cluster.access();
            let leader = st
                .leader
                .filter(|l| *l != st.id && !access.is_revoked(*l))
                .and_then(|l| st.members.get(&l).cloned());
            let Some(leader) = leader else {
                if start.elapsed() >= FIND_LEADER {
                    return Err(DirError::Unavailable("no leader reachable".into()));
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            tries += 1;
            let url = format!("{}/raft/forward", leader.raft_url.trim_end_matches('/'));
            let sent = crate::http::with_secret(self.client.post(&url), &self.secret)
                .timeout(REQUEST_TIMEOUT)
                .json(&body)
                .send()
                .await;
            let clean_retry = match sent {
                Err(e) if e.is_connect() => true, // nothing was sent
                Err(e) => {
                    return Err(DirError::Unavailable(format!(
                        "the leader may or may not have applied this write ({e}); check before retrying"
                    )));
                }
                Ok(r) if r.status().is_success() => {
                    return r.json().await.map_err(|e| {
                        DirError::Unavailable(format!(
                            "the leader applied this write but its answer was unreadable ({e})"
                        ))
                    });
                }
                // The leader could not read the request: it certainly did not run it.
                Ok(r) if r.status() == StatusCode::BAD_REQUEST => {
                    let why = r.text().await.unwrap_or_default();
                    return Err(DirError::Unavailable(format!(
                        "the leader rejected the forwarded request (not applied): {why}"
                    )));
                }
                Ok(r) if r.status() == StatusCode::UNAUTHORIZED => {
                    return Err(DirError::Unavailable(
                        "the leader refused the cluster secret".into(),
                    ));
                }
                Ok(r) => match r.json::<DirError>().await {
                    // It is not the leader (any more): it did not run the write.
                    Ok(DirError::Referral(_)) => true,
                    Ok(e) => return Err(e),
                    Err(e) => {
                        return Err(DirError::Unavailable(format!(
                            "the leader may or may not have applied this write ({e}); check before retrying"
                        )));
                    }
                },
            };
            if clean_retry
                && (tries >= MAX_TRIES || start.elapsed() >= FIND_LEADER + REQUEST_TIMEOUT)
            {
                return Err(DirError::Unavailable("no leader reachable".into()));
            }
            tokio::time::sleep(Duration::from_millis(200 * tries as u64)).await;
        }
    }
}

impl Forwarder for HttpForwarder {
    /// Called from a blocking thread (core's contract): runs on the cluster's runtime.
    fn forward(&self, who: &Principal, op: WriteOp) -> Result<(WriteResult, u64), DirError> {
        let rt = self
            .cluster
            .runtime()
            .ok_or_else(|| DirError::Unavailable("cluster not started".into()))?;
        rt.block_on(self.forward_async(who, op))
    }
}

struct Srv {
    dir: Arc<Directory>,
}

/// The largest forwarded write accepted by default (an entry with a large `jpegPhoto` fits).
pub const FORWARD_BODY_LIMIT: usize = 4 * 1024 * 1024;

/// The leader side: `POST /raft/forward`, to serve on the Raft listener next to `http::router`.
/// The follower's `who` is trusted because of the cluster credential, so the request is checked
/// from its headers (and certificate, by `auth`) before the body is read. Writes up to
/// [`FORWARD_BODY_LIMIT`].
pub fn router(dir: Arc<Directory>, secret: String, access: Arc<Access>) -> Router {
    router_with_body_limit(dir, secret, FORWARD_BODY_LIMIT, access)
}

/// [`router`] with another largest accepted write, in bytes.
pub fn router_with_body_limit(
    dir: Arc<Directory>,
    secret: String,
    limit: usize,
    access: Arc<Access>,
) -> Router {
    router_with_auth(dir, secret, limit, access, crate::http::Auth::Secret)
}

/// [`router_with_body_limit`] with the admission mode of `http::router_with_auth`. In `Either` or
/// `Certificate` mode this also turns on https-only raft URLs for membership changes (see there).
pub fn router_with_auth(
    dir: Arc<Directory>,
    secret: String,
    limit: usize,
    access: Arc<Access>,
    auth: crate::http::Auth,
) -> Router {
    // As `http::router_with_auth`: a certificate-mode member needs https raft URLs for membership changes.
    // Set here, at construction; an in-process `add_member` made before any such router is not covered.
    if auth != crate::http::Auth::Secret {
        access.require_https();
    }
    let gate = Arc::new(crate::http::Gate {
        secret,
        auth,
        access: access.clone(),
        forward: true,
    });
    Router::new()
        .route("/raft/forward", post(handle))
        .route_layer(axum::middleware::from_fn_with_state(
            gate,
            crate::http::require_auth,
        ))
        .route_layer(axum::middleware::from_fn_with_state(
            access,
            crate::access::refuse_revoked,
        ))
        .with_state(Arc::new(Srv { dir }))
        .layer(axum::extract::DefaultBodyLimit::max(limit))
}

async fn handle(State(s): State<Arc<Srv>>, body: Bytes) -> Response {
    let b: ForwardBody = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    let dir = s.dir.clone();
    match tokio::task::spawn_blocking(move || dir.apply_forwarded(&b.who, b.op)).await {
        Ok(Ok(res)) => Json(res).into_response(),
        // Referral: not the leader (the follower retries elsewhere); anything else is the answer.
        Ok(Err(e)) => (StatusCode::UNPROCESSABLE_ENTITY, Json(e)).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}
