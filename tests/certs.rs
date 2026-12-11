//! Per-member certificates on the Raft listener: the handshake, the revoke-mid-connection check on
//! both routers, and the version gate on membership (design 2.4, 2.10, 2.11, 5.0 items 2 to 4).
//!
//! The certificates are test-only, made once with openssl (tests/fixtures/certs): one root, a
//! server leaf for localhost, and member leaves 7 and 8 with URI SANs in cluster
//! 6f1c2f5e-8d7a-4c3b-9a21-0e5d7b8c9a10.

use axum::Extension;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use openraft::Vote;
use openraft::alias::{SnapshotMetaOf, VoteOf};
use openraft::raft::{AppendEntriesRequest, VoteRequest};
use openraft::rt::WatchReceiver;
use rustls::client::ClientConfig;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use rustls::{HandshakeKind, RootCertStore, ServerConfig};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use talaan_core::Directory;
use talaan_raft::TypeConfig;
mod common;

use talaan_raft::tls::{self, PeerIdentity};
use talaan_raft::{Access, Cluster, Member, MemberError, TalaanRaft, local::LocalNetwork};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const SECRET: &str = "s3cret-cluster-secret";
const SUFFIX: &str = "dc=example,dc=org";
const CLUSTER: &str = "6f1c2f5e-8d7a-4c3b-9a21-0e5d7b8c9a10";

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/certs")
            .join(name),
    )
    .unwrap()
}

/// The fixture root, and the run-time root that issues the per-member leaves (`common::pki`).
fn roots() -> Arc<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(&fixture("root.pem")).unwrap())
        .unwrap();
    roots
        .add(CertificateDer::from_pem_slice(common::pki().root_pem.as_bytes()).unwrap())
        .unwrap();
    Arc::new(roots)
}

fn verifier() -> Arc<dyn ClientCertVerifier> {
    WebPkiClientVerifier::builder(roots()).build().unwrap()
}

fn server_chain_and_key() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    (
        vec![CertificateDer::from_pem_slice(&fixture("server.pem")).unwrap()],
        PrivateKeyDer::from_pem_slice(&fixture("server.key")).unwrap(),
    )
}

/// The server config a test would get from a default rustls builder: it resumes sessions.
fn default_server_config() -> ServerConfig {
    let (chain, key) = server_chain_and_key();
    ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier())
        .with_single_cert(chain, key)
        .unwrap()
}

fn raft_listener_config() -> ServerConfig {
    let (chain, key) = server_chain_and_key();
    tls::server_config(chain, key, verifier()).unwrap()
}

/// A client that presents the given member's certificate and trusts the test root.
fn client_config(member: &str) -> Arc<ClientConfig> {
    client_config_pem(
        &fixture(&format!("{member}.pem")),
        &fixture(&format!("{member}.key")),
    )
}

/// A client that presents the run-time leaf of member `id` and trusts the test roots.
fn client_config_for(id: u64) -> Arc<ClientConfig> {
    let leaf = common::pki().member(id);
    client_config_pem(leaf.cert_pem.as_bytes(), leaf.key_pem.as_bytes())
}

fn client_config_pem(cert: &[u8], key: &[u8]) -> Arc<ClientConfig> {
    let chain = vec![CertificateDer::from_pem_slice(cert).unwrap()];
    let key = PrivateKeyDer::from_pem_slice(key).unwrap();
    Arc::new(
        ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots())
            .with_client_auth_cert(chain, key)
            .unwrap(),
    )
}

/// Two connections from one client to one server. Returns how the second handshake was done.
async fn second_handshake(server: ServerConfig) -> Option<HandshakeKind> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server));
    tokio::spawn(async move {
        for _ in 0..2 {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            tls.write_all(b"ok").await.unwrap();
            tls.shutdown().await.ok();
        }
    });
    let connector = TlsConnector::from(client_config("member7"));
    let mut kinds = Vec::new();
    for _ in 0..2 {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        // Reading to the end also processes any session ticket the server sent after the handshake.
        let mut body = Vec::new();
        tls.read_to_end(&mut body).await.unwrap();
        assert_eq!(body, b"ok");
        kinds.push(tls.get_ref().1.handshake_kind());
    }
    kinds[1]
}

#[tokio::test]
async fn the_raft_listener_never_resumes_a_session() {
    // Control: the default config does resume, so the check below can actually fail.
    assert_eq!(
        second_handshake(default_server_config()).await,
        Some(HandshakeKind::Resumed)
    );
    // The Raft listener's config: every connection is a full handshake, so the client certificate
    // and the identity taken from it are checked again each time.
    assert_ne!(
        second_handshake(raft_listener_config()).await,
        Some(HandshakeKind::Resumed)
    );
}

fn member_entry(id: u64) -> Member {
    Member {
        raft_url: format!("local://{id}"),
        ldap_url: format!("ldap://n{id}:389"),
        api_url: format!("http://n{id}:8080"),

        spki: None,
    }
}

/// One member, leader of itself, with release 0.7.0 and minimum 0.7.0.
async fn single_member(tmp: &Path) -> (Arc<Directory>, TalaanRaft, Arc<Access>) {
    let store = talaan_store_redb::RedbStore::open(&tmp.join("talaan.redb")).unwrap();
    let net = LocalNetwork::default();
    let cluster = Cluster::new(1).with_release("0.7.0", "0.7.0");
    let dir = Arc::new(
        Directory::new(
            Arc::new(store),
            vec![],
            SUFFIX,
            "cn=admin,dc=example,dc=org",
            "pw",
        )
        .unwrap()
        .with_consensus(cluster.consensus()),
    );
    let raft = cluster.start(dir.clone(), tmp, net.clone()).await.unwrap();
    net.add(1, raft.clone());
    cluster
        .form(BTreeMap::from([(1, member_entry(1))]))
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while talaan_raft::status(&raft).leader != Some(1) {
        assert!(Instant::now() < deadline, "no leader elected");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    wait_membership_committed(&raft).await;
    (dir, raft, cluster.access())
}

/// Serve the Raft routers over TLS. Each connection gets the identity of its client certificate as a
/// request extension, as the server binary does. Returns the address and the number of connections.
/// With `expired`, every connection's identity is taken as already expired.
async fn serve_tls(app: axum::Router, expired: bool) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(raft_listener_config()));
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            let (acceptor, app) = (acceptor.clone(), app.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let leaf = tls
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first().cloned());
                let svc = match leaf {
                    Some(leaf) => {
                        let peer: PeerIdentity = tls::peer_identity(CLUSTER, &leaf).unwrap();
                        let peer = PeerIdentity {
                            spki: [0; 32],
                            not_after: if expired { 1 } else { peer.not_after },
                            ..peer
                        };
                        app.layer(Extension(peer))
                    }
                    None => app,
                };
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), TowerToHyperService::new(svc))
                    .await;
            });
        }
    });
    (addr, accepted)
}

/// Awaits `f`, failing the test after 20 s instead of hanging it.
async fn within<F: std::future::Future>(f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(20), f)
        .await
        .expect("the test connection stalled for 20 s")
}

/// One HTTP/1.1 connection over TLS, driven by hand. Every request goes over this one socket, so the
/// accepted count is exact. A pooled client (reqwest) can open a second socket while the first is
/// still going back to its pool, which made these tests flaky under load.
struct OneConnection {
    sender: hyper::client::conn::http1::SendRequest<Full<axum::body::Bytes>>,
}

impl OneConnection {
    async fn open(port: u16, member: &str) -> Self {
        Self::open_with(port, client_config(member)).await
    }

    /// A connection presenting the run-time certificate of member `id`.
    async fn open_member(port: u16, id: u64) -> Self {
        Self::open_with(port, client_config_for(id)).await
    }

    async fn open_with(port: u16, config: Arc<ClientConfig>) -> Self {
        let tcp = within(TcpStream::connect(("127.0.0.1", port)))
            .await
            .unwrap();
        let tls = within(
            TlsConnector::from(config).connect(ServerName::try_from("localhost").unwrap(), tcp),
        )
        .await
        .unwrap();
        let (sender, conn) = within(hyper::client::conn::http1::handshake(TokioIo::new(tls)))
            .await
            .unwrap();
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                eprintln!("test connection ended: {e}");
            }
        });
        Self { sender }
    }

    /// Sends one request with the cluster secret and returns the status and the whole body.
    async fn send(
        &mut self,
        method: Method,
        path: &str,
        body: impl Into<axum::body::Bytes>,
    ) -> (StatusCode, String) {
        self.send_as(method, path, body, true).await
    }

    /// Sends one request without the cluster secret: only the presented certificate can admit it.
    async fn send_cert_only(
        &mut self,
        method: Method,
        path: &str,
        body: impl Into<axum::body::Bytes>,
    ) -> (StatusCode, String) {
        self.send_as(method, path, body, false).await
    }

    async fn send_as(
        &mut self,
        method: Method,
        path: &str,
        body: impl Into<axum::body::Bytes>,
        bearer: bool,
    ) -> (StatusCode, String) {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "localhost");
        if bearer {
            req = req.header(header::AUTHORIZATION, format!("Bearer {SECRET}"));
        }
        let req = req.body(Full::new(body.into())).unwrap();
        within(self.sender.ready()).await.unwrap();
        let resp = within(self.sender.send_request(req)).await.unwrap();
        let status = resp.status();
        let bytes = within(resp.into_body().collect()).await.unwrap().to_bytes();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoke_applied_mid_connection_refuses_the_next_request() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    let app = talaan_raft::http::router(raft.clone(), SECRET.into(), access.clone()).merge(
        talaan_raft::forward::router(dir, SECRET.into(), access.clone()),
    );
    let (addr, accepted) = serve_tls(app, false).await;

    // Member 7 is a member of the cluster; its certificate is the one the client presents.
    let mut conn = OneConnection::open(addr.port(), "member7").await;

    let (status, body) = conn.send(Method::GET, "/raft/status", "").await;
    assert_eq!(status, 200, "a live, unrevoked member is served");
    let st: talaan_raft::Status = serde_json::from_str(&body).unwrap();
    assert_eq!(
        st.release.as_deref(),
        Some("0.7.0"),
        "status reports the member's release"
    );

    talaan_raft::revoke_member(&raft, &access, 7).await.unwrap();
    assert!(access.is_revoked(7));

    // The same connection (one accepted socket for every request) now gets 403 on both routers.
    let (status, body) = conn.send(Method::GET, "/raft/status", "").await;
    assert_eq!(status, 403);
    assert!(body.contains("removed"));
    let (status, _) = conn.send(Method::POST, "/raft/forward", "{}").await;
    assert_eq!(
        status, 403,
        "the forward route refuses a removed member too"
    );
    // The other Raft routes are behind the same check, so a removed member is refused before any
    // body is read or handler runs.
    for route in ["append", "vote", "prevote", "snapshot"] {
        let (status, _) = conn
            .send(Method::POST, &format!("/raft/{route}"), "{}")
            .await;
        assert_eq!(status, 403, "/raft/{route} refuses a removed member");
    }
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "every request used one connection"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_identity_is_refused_on_a_live_connection() {
    let tmp = tempfile::tempdir().unwrap();
    let (_dir, raft, access) = single_member(tmp.path()).await;
    let app = talaan_raft::http::router(raft, SECRET.into(), access);
    let (addr, accepted) = serve_tls(app, true).await;
    let mut conn = OneConnection::open(addr.port(), "member7").await;
    for _ in 0..2 {
        let (status, _) = conn.send(Method::GET, "/raft/status", "").await;
        assert_eq!(
            status, 401,
            "an expired identity is refused, on the same connection"
        );
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

/// A server that records the head of every request it gets. With `redirect_to`, it answers every
/// request with a 302 to that URL; otherwise with a 200 and body `null`.
async fn recording_server(redirect_to: Option<String>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                return;
            };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if tcp.read_exact(&mut byte).await.is_err() {
                    break;
                }
                head.push(byte[0]);
            }
            log.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&head).into_owned());
            let reply = match &redirect_to {
                Some(to) => format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
                None => "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnull".to_string(),
            };
            let _ = tcp.write_all(reply.as_bytes()).await;
        }
    });
    (url, seen)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn joining_never_sends_the_cluster_secret_to_the_joiner_url() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    // The joiner's URL redirects to a second server. Neither server may see the cluster secret, and
    // the redirect must not be followed.
    let (hop, hop_seen) = recording_server(None).await;
    let (joiner, joiner_seen) = recording_server(Some(hop)).await;
    let (bad_scheme_host, bad_seen) = recording_server(None).await;
    let app = talaan_raft::http::router(raft, SECRET.into(), access.clone())
        .merge(talaan_raft::forward::router(dir, SECRET.into(), access));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let http = reqwest::Client::new();
    let add = |url: &str| {
        http.post(format!("{base}/raft/members"))
            .bearer_auth(SECRET)
            .json(&serde_json::json!({
                "id": 9,
                "member": { "raft_url": url, "ldap_url": "ldap://j:389", "api_url": "" }
            }))
            .send()
    };

    let r = add(&joiner).await.unwrap();
    assert_eq!(
        r.status(),
        422,
        "a joiner that reports no release is refused"
    );
    assert!(r.text().await.unwrap().contains("reports no release"));
    assert!(
        !joiner_seen.lock().unwrap().is_empty(),
        "the release was read, without credentials"
    );
    assert!(
        hop_seen.lock().unwrap().is_empty(),
        "a redirect is not followed"
    );
    for head in joiner_seen.lock().unwrap().iter() {
        assert!(
            !head.to_ascii_lowercase().contains("authorization"),
            "{head}"
        );
    }

    // A valid http raft_url on a member that fails the check (bad ldap_url) is refused before
    // anything is sent to the raft_url.
    let r = http
        .post(format!("{base}/raft/members"))
        .bearer_auth(SECRET)
        .json(&serde_json::json!({
            "id": 9,
            "member": { "raft_url": bad_scheme_host, "ldap_url": "ftp://j:389", "api_url": "" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 422);
    assert!(r.text().await.unwrap().contains("not a valid URL"));
    assert!(
        bad_seen.lock().unwrap().is_empty(),
        "no request before the URL is checked"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn release_polls_skip_a_revoked_member() {
    let tmp = tempfile::tempdir().unwrap();
    let (_dir, raft, access) = single_member(tmp.path()).await;
    let (url, seen) = recording_server(None).await;
    // Member 7 is in the committed membership, then revoked.
    let member = Member {
        raft_url: url,
        ldap_url: "ldap://m7:389".into(),
        api_url: String::new(),

        spki: None,
    };
    raft.add_learner(7, member, false).await.unwrap();
    wait_membership_committed(&raft).await;
    access.observe_release(7, Some("0.7.0".into()));
    talaan_raft::revoke_member(&raft, &access, 7).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let baseline = seen.lock().unwrap().len();
    let client = talaan_raft::release_client(None).unwrap();
    talaan_raft::poll_releases(&raft, &access, &client).await;
    assert_eq!(
        seen.lock().unwrap().len(),
        baseline,
        "no request reaches a revoked member, not even a release read"
    );
}

#[tokio::test]
async fn add_member_refuses_a_removed_id_an_unknown_release_and_an_old_one() {
    let tmp = tempfile::tempdir().unwrap();
    let (_dir, raft, access) = single_member(tmp.path()).await;

    let refused = |r: Result<talaan_raft::Status, MemberError>| match r {
        Err(MemberError::Refused(m)) => m,
        other => panic!("expected a refusal, got {other:?}"),
    };
    let m = refused(talaan_raft::add_member(&raft, &access, 9, member_entry(9), false).await);
    assert!(m.contains("reports no release"), "{m}");

    access.observe_release(9, Some("0.6.0".into()));
    let m = refused(talaan_raft::add_member(&raft, &access, 9, member_entry(9), false).await);
    assert!(m.contains("older"), "{m}");

    talaan_raft::revoke_member(&raft, &access, 7).await.unwrap();
    let m = refused(talaan_raft::add_member(&raft, &access, 7, member_entry(7), false).await);
    assert!(m.contains("removed") && m.contains("new id"), "{m}");
}

#[tokio::test]
async fn revoke_waits_for_an_uncommitted_membership_change() {
    let tmp = tempfile::tempdir().unwrap();
    let (_dir, raft, access) = single_member(tmp.path()).await;
    // Member 2 is a learner that nothing can reach, so it is committed (one voter is a majority) but
    // never caught up. Its release is unknown, so the gate stops a Revoke.
    raft.add_learner(2, member_entry(2), false).await.unwrap();
    wait_membership_committed(&raft).await;
    let refused = talaan_raft::revoke_member(&raft, &access, 7)
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, MemberError::Refused(m) if m.contains("version gate")),
        "{refused}"
    );

    // Once member 2 is known to be new enough, the Revoke goes through.
    access.observe_release(2, Some("0.7.0".into()));
    talaan_raft::revoke_member(&raft, &access, 7).await.unwrap();
    assert!(access.is_revoked(7));
}

#[tokio::test]
async fn a_pending_membership_change_blocks_the_revoke() {
    let tmp = tempfile::tempdir().unwrap();
    let (_dir, raft, access) = single_member(tmp.path()).await;
    // Promoting member 2 to voter needs its acknowledgement, which never comes: the change stays
    // uncommitted, and the effective membership differs from the committed one.
    raft.add_learner(2, member_entry(2), false).await.unwrap();
    access.observe_release(2, Some("0.7.0".into()));
    let pending = {
        let raft = raft.clone();
        tokio::spawn(async move {
            let _ = raft
                .change_membership(openraft::ChangeMembers::AddVoterIds([2].into()), false)
                .await;
        })
    };
    // Wait until the pending change is in the effective membership but not the committed one.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let m = raft.metrics();
        let m = m.borrow_watched();
        if m.membership_config != m.committed_membership_config {
            break;
        }
        drop(m);
        assert!(
            Instant::now() < deadline,
            "the membership change never appeared"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let refused = talaan_raft::revoke_member(&raft, &access, 7)
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, MemberError::Refused(m) if m.contains("not committed")),
        "{refused}"
    );
    pending.abort();
}

// ---- Client identity (certificate mode): outbound identity, the admission modes, the https-only check,
// the capped release read, and the status fields. ----

use talaan_raft::http::{AddMember, Auth, HttpNetwork};

fn member_identity() -> reqwest::Identity {
    reqwest::Identity::from_pem(&[fixture("member7.key"), fixture("member7.pem")].concat()).unwrap()
}

/// The run-time certificate of member `id`, presented as this member's identity.
fn identity_for(id: u64) -> reqwest::Identity {
    let leaf = common::pki().member(id);
    reqwest::Identity::from_pem(format!("{}{}", leaf.key_pem, leaf.cert_pem).as_bytes()).unwrap()
}

fn root_pem() -> Vec<u8> {
    fixture("root.pem")
}

/// A reqwest client that trusts the test root and presents member 7 (the certificate mode client).
fn member_client() -> reqwest::Client {
    reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(&root_pem()).unwrap()])
        .identity(member_identity())
        .build()
        .unwrap()
}

/// As `member_client`, presenting the run-time certificate of member `id`.
fn member_client_as(id: u64) -> reqwest::Client {
    reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(&root_pem()).unwrap()])
        .identity(identity_for(id))
        .build()
        .unwrap()
}

/// Adds `id` as a learner and waits until this member admits its certificate (the membership entry
/// has committed and been applied, which `admits` reads).
async fn admit_learner(raft: &TalaanRaft, access: &Access, id: u64) {
    raft.add_learner(id, member_entry(id), false).await.unwrap();
    wait_membership_committed(raft).await;
    tokio::time::timeout(Duration::from_secs(20), async {
        while !access.admits_forward(id) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the committed learner is never admitted");
}

/// A cluster member whose peers are reached over `https` with member 7's certificate.
async fn certified_node(data: &Path, id: u64) -> (Arc<Directory>, TalaanRaft, Cluster) {
    std::fs::create_dir_all(data).unwrap();
    let store = talaan_store_redb::RedbStore::open(&data.join("talaan.redb")).unwrap();
    // A joiner has no founder list of its own, so it is given the founder (member 1).
    let cluster = Cluster::new(id)
        .with_release("0.7.0", "0.7.0")
        .admit_before_membership([1]);
    let dir = Arc::new(
        Directory::new(
            Arc::new(store),
            vec![],
            SUFFIX,
            "cn=admin,dc=example,dc=org",
            "pw",
        )
        .unwrap()
        .with_consensus(cluster.consensus()),
    );
    let root = root_pem();
    let net =
        HttpNetwork::with_identity(String::new(), Some(root.as_slice()), Some(identity_for(id)))
            .unwrap();
    let raft = cluster.start(dir.clone(), data, net).await.unwrap();
    (dir, raft, cluster)
}

fn https_member(port: u16) -> Member {
    Member {
        raft_url: format!("https://localhost:{port}"),
        ldap_url: format!("ldap://localhost:{port}"),
        api_url: String::new(),

        spki: None,
    }
}

async fn wait_for_leader(raft: &TalaanRaft, id: u64) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while talaan_raft::status(raft).leader != Some(id) {
        assert!(Instant::now() < deadline, "no leader {id} elected");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Wait until the membership is committed with no pending change, the state `revoke_member` gates
/// on. A leader is elected before its membership entry commits, so a Revoke right after forming or
/// changing membership can be refused.
async fn wait_membership_committed(raft: &TalaanRaft) {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            {
                let m = raft.metrics();
                let m = m.borrow_watched();
                if m.membership_config == m.committed_membership_config {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the membership change never committed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_members_replicate_over_tls_with_certificates_and_no_bearer() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir1, raft1, c1) = certified_node(&tmp.path().join("n1"), 1).await;
    let (dir2, raft2, c2) = certified_node(&tmp.path().join("n2"), 2).await;
    let root = root_pem();

    // Member 2 (the joiner): certificate mode only. It serves the forward route too.
    let joiner_app = talaan_raft::http::router_with_auth(
        raft2.clone(),
        String::new(),
        talaan_raft::http::DEFAULT_BODY_LIMIT,
        c2.access(),
        Auth::Certificate,
        talaan_raft::release_client_with_identity(Some(root.as_slice()), Some(identity_for(2)))
            .unwrap(),
    )
    .merge(talaan_raft::forward::router_with_auth(
        dir2,
        String::new(),
        talaan_raft::forward::FORWARD_BODY_LIMIT,
        c2.access(),
        Auth::Certificate,
    ));
    let (addr2, _) = serve_tls(joiner_app, false).await;

    // Member 1 (the leader): either credential. Its release client is the caller's: root + identity.
    let leader_app = |release: reqwest::Client| {
        talaan_raft::http::router_with_auth(
            raft1.clone(),
            SECRET.into(),
            talaan_raft::http::DEFAULT_BODY_LIMIT,
            c1.access(),
            Auth::Either,
            release,
        )
        .merge(talaan_raft::forward::router_with_auth(
            dir1.clone(),
            SECRET.into(),
            talaan_raft::forward::FORWARD_BODY_LIMIT,
            c1.access(),
            Auth::Either,
        ))
    };
    let supplied =
        talaan_raft::release_client_with_identity(Some(root.as_slice()), Some(identity_for(1)))
            .unwrap();
    let (addr1, _) = serve_tls(leader_app(supplied), false).await;
    // The same leader with the default client (system roots, no identity): the joiner cannot be read.
    let (addr1_default, _) = serve_tls(
        leader_app(talaan_raft::release_client(None).unwrap()),
        false,
    )
    .await;

    c1.form(BTreeMap::from([(1, https_member(addr1.port()))]))
        .await
        .unwrap();
    wait_for_leader(&raft1, 1).await;

    let add = AddMember {
        id: 2,
        member: Member {
            spki: Some(key_of(&common::pki().member(2).cert_pem).1),
            ..https_member(addr2.port())
        },
        voter: true,
    };
    // Member 1 (the founder) presents its certificate: the joiner admits it before it has a membership.
    let client = member_client_as(1);
    // Control: with the default client the leader cannot read the joiner's release, so it refuses.
    let refused = client
        .post(format!(
            "https://localhost:{}/raft/members",
            addr1_default.port()
        ))
        .bearer_auth(SECRET)
        .json(&add)
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 422);
    assert!(refused.text().await.unwrap().contains("no release"));

    // The leader with the supplied client reads the release (over TLS with its certificate) and adds
    // member 2, which replicates to it over TLS with certificates only.
    let added = client
        .post(format!("https://localhost:{}/raft/members", addr1.port()))
        .bearer_auth(SECRET)
        .json(&add)
        .send()
        .await
        .unwrap();
    assert_eq!(added.status(), 200, "{}", added.text().await.unwrap());

    // Member 2 accepts the leader's traffic with no bearer, and reports its mode.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let st: serde_json::Value = client
            .get(format!("https://localhost:{}/raft/status", addr2.port()))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if st["leader"] == 1 {
            assert_eq!(st["mode"], "certs");
            assert_eq!(st["release"], "0.7.0");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "member 2 never heard from leader 1: {st}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // No client certificate: the TLS listener refuses the handshake.
    let anonymous = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(&root).unwrap()])
        .build()
        .unwrap();
    assert!(
        anonymous
            .get(format!("https://localhost:{}/raft/status", addr2.port()))
            .send()
            .await
            .is_err()
    );
}

/// The admission rule of each mode, on the protocol routes, the membership routes and status, over a
/// plain connection where the identity is a request extension (so the bearer and the certificate can be
/// varied independently).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_mode_admits_exactly_its_credentials() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    // Each case admits a fresh learner: its certificate is admitted in the certificate modes (a
    // certificate for a non-member is refused, see the tests below). The member-route check removes
    // the learner (DELETE with a bearer), and a removed id is never added again.
    let mut id = 6;
    for auth in [Auth::Secret, Auth::Either, Auth::Certificate] {
        for (cert, bearer) in [(false, false), (false, true), (true, false), (true, true)] {
            id += 1;
            admit_learner(&raft, &access, id).await;
            let identity = PeerIdentity {
                spki: [0; 32],
                id,
                not_after: 4_000_000_000,
            };
            let app = talaan_raft::http::router_with_auth(
                raft.clone(),
                SECRET.into(),
                talaan_raft::http::DEFAULT_BODY_LIMIT,
                access.clone(),
                auth,
                talaan_raft::release_client(None).unwrap(),
            )
            .merge(talaan_raft::forward::router_with_auth(
                dir.clone(),
                SECRET.into(),
                talaan_raft::forward::FORWARD_BODY_LIMIT,
                access.clone(),
                auth,
            ));
            let addr = serve_plain(app, cert.then_some(identity)).await;
            let http = reqwest::Client::new();
            let with_bearer = |r: reqwest::RequestBuilder| {
                if bearer { r.bearer_auth(SECRET) } else { r }
            };
            let case = format!("{auth:?} cert={cert} bearer={bearer}");

            // Protocol routes and forward: admitted when the mode's credential is present. An admitted
            // request then fails to parse the "{}" body (400), so 401 means refused.
            let admitted = match auth {
                Auth::Secret => bearer,
                Auth::Either => cert || bearer,
                Auth::Certificate => cert,
            };
            for route in ["append", "vote", "prevote", "snapshot", "forward"] {
                let r = with_bearer(http.post(format!("http://{addr}/raft/{route}")).body("{}"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    r.status() != 401,
                    admitted,
                    "{case}: /raft/{route} gave {}",
                    r.status()
                );
            }
            let st = with_bearer(http.get(format!("http://{addr}/raft/status")))
                .send()
                .await
                .unwrap();
            assert_eq!(
                st.status() == 200,
                admitted,
                "{case}: status gave {}",
                st.status()
            );
            if admitted {
                let v: serde_json::Value = st.json().await.unwrap();
                assert_eq!(v["mode"], auth.as_str(), "{case}");
            }

            // Membership routes: the secret only, whatever the mode. A member certificate never adds or
            // removes a member.
            let member_requests = [
                with_bearer(http.post(format!("http://{addr}/raft/members")).body("{}")),
                with_bearer(
                    http.put(format!("http://{addr}/raft/members/{id}"))
                        .body("{}"),
                ),
                with_bearer(http.delete(format!("http://{addr}/raft/members/{id}"))),
            ];
            for r in member_requests {
                let members = r.send().await.unwrap();
                assert_eq!(
                    members.status() != 401,
                    bearer,
                    "{case}: members gave {}",
                    members.status()
                );
            }
        }
    }
}

/// Serve a router on plain HTTP; with `identity`, every request carries it as its certificate identity.
async fn serve_plain(app: axum::Router, identity: Option<PeerIdentity>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = match identity {
        Some(peer) => app.layer(Extension(peer)),
        None => app,
    };
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_or_revoked_identity_is_refused_in_certificate_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    admit_learner(&raft, &access, 7).await;
    // The revoke below waits on the version gate, which needs member 7's release. It was polled
    // from a live member in a real cluster; here it is recorded directly (`observe_release`).
    access.observe_release(7, Some("0.7.0".into()));
    let app = |access: Arc<Access>| {
        talaan_raft::http::router_with_auth(
            raft.clone(),
            String::new(),
            talaan_raft::http::DEFAULT_BODY_LIMIT,
            access.clone(),
            Auth::Certificate,
            talaan_raft::release_client(None).unwrap(),
        )
        .merge(talaan_raft::forward::router_with_auth(
            dir.clone(),
            String::new(),
            talaan_raft::forward::FORWARD_BODY_LIMIT,
            access,
            Auth::Certificate,
        ))
    };
    // Valid certificate: admitted with no bearer at all.
    let ok = serve_plain(
        app(access.clone()),
        Some(PeerIdentity {
            spki: [0; 32],
            id: 7,
            not_after: 4_000_000_000,
        }),
    )
    .await;
    let http = reqwest::Client::new();
    let r = http
        .get(format!("http://{ok}/raft/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    // Expired: refused, even with the secret, before the mode is read.
    let expired = serve_plain(
        app(access.clone()),
        Some(PeerIdentity {
            spki: [0; 32],
            id: 7,
            not_after: 1,
        }),
    )
    .await;
    let r = http
        .get(format!("http://{expired}/raft/status"))
        .bearer_auth(SECRET)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    // Revoked: refused with 403 by the same check on every route.
    talaan_raft::revoke_member(&raft, &access, 7).await.unwrap();
    let revoked = serve_plain(
        app(access.clone()),
        Some(PeerIdentity {
            spki: [0; 32],
            id: 7,
            not_after: 4_000_000_000,
        }),
    )
    .await;
    let r = http
        .get(format!("http://{revoked}/raft/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn certificate_mode_requires_https_raft_urls_for_membership_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let (_dir, raft, access) = single_member(tmp.path()).await;
    // Before any certificate mode router exists, the default accepts plain and local URLs.
    let plain = Member {
        raft_url: "http://127.0.0.1:1".into(),
        ..member_entry(1)
    };
    talaan_raft::set_addresses(&raft, &access, 1, plain.clone())
        .await
        .expect("the default accepts http://");

    // Building a certificate mode router turns the https-only rule on for this member.
    let _router = talaan_raft::http::router_with_auth(
        raft.clone(),
        String::new(),
        talaan_raft::http::DEFAULT_BODY_LIMIT,
        access.clone(),
        Auth::Certificate,
        talaan_raft::release_client(None).unwrap(),
    );
    assert!(access.https_only());
    for bad in ["http://127.0.0.1:1", "local://1"] {
        let m = Member {
            raft_url: bad.into(),
            ..member_entry(1)
        };
        let e = talaan_raft::set_addresses(&raft, &access, 1, m).await;
        assert!(
            matches!(e, Err(MemberError::Refused(ref s)) if s.contains("not a valid URL")),
            "{bad}: {e:?}"
        );
        let m = Member {
            raft_url: bad.into(),
            ..member_entry(9)
        };
        let e = talaan_raft::add_member(&raft, &access, 9, m, false).await;
        assert!(
            matches!(e, Err(MemberError::Refused(ref s)) if s.contains("not a valid URL")),
            "{bad}: {e:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_answer_over_the_cap_is_not_read() {
    let tmp = tempfile::tempdir().unwrap();
    let (_dir, raft, access) = single_member(tmp.path()).await;
    // A joiner whose release answer is valid JSON but larger than the cap (a release, then padding).
    let padded = format!("\"0.7.0\"{}", " ".repeat(8 * 1024));
    let joiner = axum::Router::new().route(
        "/raft/release",
        axum::routing::get(move || {
            let padded = padded.clone();
            async move { ([("content-type", "application/json")], padded) }
        }),
    );
    let (joiner_addr, _) = serve_tls(joiner, false).await;
    let app = talaan_raft::http::router_with_auth(
        raft.clone(),
        SECRET.into(),
        talaan_raft::http::DEFAULT_BODY_LIMIT,
        access.clone(),
        Auth::Either,
        talaan_raft::release_client_with_identity(
            Some(root_pem().as_slice()),
            Some(member_identity()),
        )
        .unwrap(),
    );
    let (addr, _) = serve_tls(app, false).await;
    // Refused at once as "no release". Without the cap the release 0.7.0 would pass the gate and the
    // add would wait on a learner that never comes, so the timeout below would fail.
    let r = tokio::time::timeout(
        Duration::from_secs(5),
        member_client()
            .post(format!("https://localhost:{}/raft/members", addr.port()))
            .bearer_auth(SECRET)
            .json(&AddMember {
                id: 9,
                member: https_member(joiner_addr.port()),
                voter: false,
            })
            .send(),
    )
    .await
    .expect("the refusal comes at once")
    .unwrap();
    assert_eq!(r.status(), 422);
    assert!(r.text().await.unwrap().contains("no release"));
}

#[test]
fn status_fields_are_serde_defaulted_both_ways() {
    // An old member's status (no mode fields) reads into the new shape.
    let old = r#"{"id":1,"state":"Leader","leader":1,"term":2,"last_applied":3,
        "voters":[1],"members":{},"release":"0.7.0"}"#;
    let st: talaan_raft::Status = serde_json::from_str(old).unwrap();
    assert_eq!(st.mode, None);
    assert_eq!(st.accepted_member_spki, None);
    assert_eq!(st.cert_issuer_spki, None);
    // A status without the fields set does not write them, so an old reader sees what it always saw.
    let v = serde_json::to_value(&st).unwrap();
    for k in ["mode", "accepted_member_spki", "cert_issuer_spki"] {
        assert!(v.get(k).is_none(), "{k} written when unset");
    }
    // A new member's fields read back.
    let new = r#"{"id":1,"state":"Leader","leader":1,"term":2,"last_applied":3,"voters":[1],
        "members":{},"mode":"certs","accepted_member_spki":["sha256/AAA="],"cert_issuer_spki":"sha256/BBB="}"#;
    let st: talaan_raft::Status = serde_json::from_str(new).unwrap();
    assert_eq!(st.mode.as_deref(), Some("certs"));
    assert_eq!(
        st.accepted_member_spki,
        Some(vec!["sha256/AAA=".to_string()])
    );
    assert_eq!(st.cert_issuer_spki.as_deref(), Some("sha256/BBB="));
}

/// The protocol routes, forward and the membership routes, each as (method, path, has a "{}" body).
fn every_raft_route() -> Vec<(reqwest::Method, &'static str, bool)> {
    vec![
        (reqwest::Method::GET, "/raft/status", false),
        (reqwest::Method::POST, "/raft/append", true),
        (reqwest::Method::POST, "/raft/vote", true),
        (reqwest::Method::POST, "/raft/prevote", true),
        (reqwest::Method::POST, "/raft/snapshot", true),
        (reqwest::Method::POST, "/raft/forward", true),
        (reqwest::Method::POST, "/raft/members", true),
        (reqwest::Method::PUT, "/raft/members/7", true),
        (reqwest::Method::DELETE, "/raft/members/7", false),
    ]
}

/// Both raft routers for `auth`, over one member's state.
fn raft_app(
    raft: &TalaanRaft,
    dir: &Arc<Directory>,
    access: &Arc<Access>,
    auth: Auth,
) -> axum::Router {
    talaan_raft::http::router_with_auth(
        raft.clone(),
        SECRET.into(),
        talaan_raft::http::DEFAULT_BODY_LIMIT,
        access.clone(),
        auth,
        talaan_raft::release_client(None).unwrap(),
    )
    .merge(talaan_raft::forward::router_with_auth(
        dir.clone(),
        SECRET.into(),
        talaan_raft::forward::FORWARD_BODY_LIMIT,
        access.clone(),
        auth,
    ))
}

/// An expired identity is refused with 401, and a revoked one with 403, on every route and in every
/// mode, with or without a valid bearer. Both checks run before the mode is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_and_revoked_identities_are_refused_on_every_route_and_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    let http = reqwest::Client::new();
    let expired = PeerIdentity {
        spki: [0; 32],
        id: 7,
        not_after: 1,
    };
    let valid = PeerIdentity {
        spki: [0; 32],
        id: 7,
        not_after: 4_000_000_000,
    };
    for (phase, peer, want) in [("expired", expired, 401), ("revoked", valid, 403)] {
        if phase == "revoked" {
            talaan_raft::revoke_member(&raft, &access, 7).await.unwrap();
        }
        for auth in [Auth::Secret, Auth::Either, Auth::Certificate] {
            let addr = serve_plain(raft_app(&raft, &dir, &access, auth), Some(peer)).await;
            for (method, path, body) in every_raft_route() {
                for bearer in [false, true] {
                    let mut r = http.request(method.clone(), format!("http://{addr}{path}"));
                    if body {
                        r = r.body("{}");
                    }
                    if bearer {
                        r = r.bearer_auth(SECRET);
                    }
                    let got = r.send().await.unwrap().status();
                    assert_eq!(
                        got, want,
                        "{phase} identity, {auth:?}, {method} {path}, bearer={bearer}"
                    );
                }
            }
        }
    }
}

/// A forward-only certificate-mode router turns https-only raft URLs on for this member, so membership
/// changes refuse `http://` and `local://` from then on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forward_only_certificate_router_requires_https() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    let _forward = talaan_raft::forward::router_with_auth(
        dir,
        String::new(),
        talaan_raft::forward::FORWARD_BODY_LIMIT,
        access.clone(),
        Auth::Certificate,
    );
    assert!(access.https_only());
    for bad in ["http://127.0.0.1:1", "local://1"] {
        let m = Member {
            raft_url: bad.into(),
            ..member_entry(1)
        };
        let e = talaan_raft::set_addresses(&raft, &access, 1, m).await;
        assert!(
            matches!(e, Err(MemberError::Refused(ref s)) if s.contains("not a valid URL")),
            "{bad}: {e:?}"
        );
    }
}

/// Over HTTP in certificate mode, POST and PUT on the membership routes refuse `http://` and `local://`
/// raft URLs (422) before any change. The bearer is what admits the request to that check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn certificate_mode_refuses_plain_raft_urls_over_http() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    let app = raft_app(&raft, &dir, &access, Auth::Certificate);
    let (addr, _) = serve_tls(app, false).await;
    let client = member_client();
    let base = format!("https://localhost:{}/raft/members", addr.port());
    for bad in ["http://127.0.0.1:1", "local://9"] {
        let m = Member {
            raft_url: bad.into(),
            ..member_entry(9)
        };
        let posted = client
            .post(&base)
            .bearer_auth(SECRET)
            .json(&AddMember {
                id: 9,
                member: m.clone(),
                voter: false,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(posted.status(), 422, "POST {bad}");
        assert!(posted.text().await.unwrap().contains("not a valid URL"));
        let put = client
            .put(format!("{base}/1"))
            .bearer_auth(SECRET)
            .json(&m)
            .send()
            .await
            .unwrap();
        assert_eq!(put.status(), 422, "PUT {bad}");
        assert!(put.text().await.unwrap().contains("not a valid URL"));
    }
    assert_eq!(
        talaan_raft::status(&raft).members.len(),
        1,
        "nothing was added"
    );
}

/// A client built for an identity does not follow a redirect: a 307 to a second listener is returned as
/// it is, and the second listener gets no request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_identity_client_does_not_follow_redirects() {
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let second = axum::Router::new().route(
        "/raft/status",
        axum::routing::get(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            async {}
        }),
    );
    let second_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second_addr = second_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(second_listener, second).await.unwrap() });
    let target = format!("http://{second_addr}/raft/status");
    let first = axum::Router::new().route(
        "/raft/status",
        axum::routing::get(move || {
            let target = target.clone();
            async move { axum::response::Redirect::temporary(&target) }
        }),
    );
    let first_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let first_addr = first_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(first_listener, first).await.unwrap() });

    let client = talaan_raft::http::client_builder_with_identity(None, Some(member_identity()))
        .unwrap()
        .build()
        .unwrap();
    let r = client
        .get(format!("http://{first_addr}/raft/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 307);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "the second listener got a request"
    );
}

/// The release answer is streamed in many small chunks (no Content-Length), over the 4 KiB cap in total.
/// It is refused as "no release", at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chunked_release_answer_over_the_cap_is_not_read() {
    let tmp = tempfile::tempdir().unwrap();
    let (_dir, raft, access) = single_member(tmp.path()).await;
    let mut chunks = vec![axum::body::Bytes::from_static(b"\"0.7.0\"")];
    chunks.extend((0..100).map(|_| axum::body::Bytes::from(vec![b' '; 64])));
    let joiner = axum::Router::new().route(
        "/raft/release",
        axum::routing::get(move || {
            let chunks = chunks.clone();
            async move {
                axum::body::Body::from_stream(futures_util::stream::iter(
                    chunks.into_iter().map(Ok::<_, std::io::Error>),
                ))
            }
        }),
    );
    let (joiner_addr, _) = serve_tls(joiner, false).await;
    let app = talaan_raft::http::router_with_auth(
        raft.clone(),
        SECRET.into(),
        talaan_raft::http::DEFAULT_BODY_LIMIT,
        access.clone(),
        Auth::Either,
        talaan_raft::release_client_with_identity(
            Some(root_pem().as_slice()),
            Some(member_identity()),
        )
        .unwrap(),
    );
    let (addr, _) = serve_tls(app, false).await;
    let r = tokio::time::timeout(
        Duration::from_secs(5),
        member_client()
            .post(format!("https://localhost:{}/raft/members", addr.port()))
            .bearer_auth(SECRET)
            .json(&AddMember {
                id: 9,
                member: https_member(joiner_addr.port()),
                voter: false,
            })
            .send(),
    )
    .await
    .expect("the refusal comes at once")
    .unwrap();
    assert_eq!(r.status(), 422);
    assert!(r.text().await.unwrap().contains("no release"));
}

/// A vote request from `leader` at `term` (a candidate's non-committed vote).
fn vote_body(term: u64, leader: u64) -> String {
    serde_json::to_string(&VoteRequest::<TypeConfig> {
        vote: Vote::new(term, leader),
        last_log_id: None,
        leadership_transfer_from: None,
    })
    .unwrap()
}

/// An empty AppendEntries from `leader` at `term`.
fn append_body(term: u64, leader: u64) -> String {
    serde_json::to_string(&AppendEntriesRequest::<TypeConfig> {
        vote: Vote::new_committed(term, leader),
        prev_log_id: None,
        entries: vec![],
        leader_commit: None,
    })
    .unwrap()
}

/// Certificate mode: the body's sender must be the certificate's member. Member 7 is a learner here
/// (committed, and unreachable so it never replicates), so the refusal below comes from the body id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_certificate_must_name_its_own_id_in_the_body() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    admit_learner(&raft, &access, 3).await;
    let (addr, _) = serve_tls(raft_app(&raft, &dir, &access, Auth::Certificate), false).await;
    let mut conn = OneConnection::open_member(addr.port(), 3).await;

    // A learner's own status is served: the membership check admits it.
    let (status, _) = conn.send(Method::GET, "/raft/status", "").await;
    assert_eq!(status, 200, "a committed learner is admitted");

    // (a) vote and prevote naming leader 1, sent by member 3.
    for path in ["/raft/vote", "/raft/prevote"] {
        let (status, _) = conn.send(Method::POST, path, vote_body(1000, 1)).await;
        assert_eq!(status, 403, "{path} names candidate 1, sent by member 3");
    }
    // (b) append naming leader 1, sent by member 3.
    let (status, _) = conn
        .send(Method::POST, "/raft/append", append_body(1000, 1))
        .await;
    assert_eq!(status, 403, "append names leader 1, sent by member 3");
}

/// A forwarded delete by an anonymous principal, as a follower sends it (a valid body).
const FORWARD_DELETE: &str =
    r#"{"who":"Anonymous","op":{"Delete":{"dn":"cn=nobody,dc=example,dc=org"}}}"#;

/// Forward admits only an id in the leader's latest membership: a certificate for member 2, which was
/// never added, is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forward_from_a_non_member_certificate_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    let (addr, _) = serve_tls(raft_app(&raft, &dir, &access, Auth::Certificate), false).await;
    let mut conn = OneConnection::open_member(addr.port(), 2).await;
    let (status, _) = conn
        .send(Method::POST, "/raft/forward", FORWARD_DELETE)
        .await;
    assert_eq!(status, 403, "forward from a non-member certificate");
}

/// A node with no committed membership admits a certificate only for an id it was given: member 2 is
/// not on its admit list, so its append is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_append_to_a_node_without_membership_refuses_a_non_admitted_id() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = uninitialized(tmp.path(), &[1]).await;
    let (addr, _) = serve_tls(raft_app(&raft, &dir, &access, Auth::Certificate), false).await;
    let mut conn = OneConnection::open_member(addr.port(), 2).await;
    let (status, _) = conn
        .send(Method::POST, "/raft/append", append_body(1000, 2))
        .await;
    assert_eq!(status, 403, "append from a non-admitted certificate");
}

/// A snapshot body whose vote is from `leader` (valid JSON; no log, no data).
fn snapshot_body(term: u64, leader: u64) -> String {
    #[derive(serde::Serialize)]
    struct Body {
        vote: VoteOf<TypeConfig>,
        meta: SnapshotMetaOf<TypeConfig>,
        data: String,
    }
    serde_json::to_string(&Body {
        vote: Vote::new_committed(term, leader),
        meta: SnapshotMetaOf::<TypeConfig> {
            last_log_id: None,
            last_membership: Default::default(),
        },
        data: String::new(),
    })
    .unwrap()
}

/// A snapshot whose sender (its vote's leader) is not the certificate's member is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_snapshot_naming_another_sender_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    admit_learner(&raft, &access, 3).await;
    let (addr, _) = serve_tls(raft_app(&raft, &dir, &access, Auth::Certificate), false).await;
    let mut conn = OneConnection::open_member(addr.port(), 3).await;
    let (status, _) = conn
        .send(Method::POST, "/raft/snapshot", snapshot_body(1000, 1))
        .await;
    assert_eq!(status, 403, "snapshot from leader 1 sent by member 3");
}

/// Either mode: a certificate for member 3 with a valid bearer, and a body that names member 1, is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn either_mode_refuses_a_body_that_names_another_member() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    admit_learner(&raft, &access, 3).await;
    let (addr, _) = serve_tls(raft_app(&raft, &dir, &access, Auth::Either), false).await;
    // OneConnection sends the cluster secret as the bearer on every request.
    let mut conn = OneConnection::open_member(addr.port(), 3).await;
    let (status, _) = conn
        .send(Method::POST, "/raft/append", append_body(1000, 1))
        .await;
    assert_eq!(status, 403, "certificate for 3 and bearer, body names 1");
}

/// A revoked member's certificate is refused on the Raft routes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoked_members_certificate_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    admit_learner(&raft, &access, 3).await;
    // The revoke's version gate reads member 3's release; record it directly.
    access.observe_release(3, Some("0.7.0".into()));
    talaan_raft::revoke_member(&raft, &access, 3).await.unwrap();
    let (addr, _) = serve_tls(raft_app(&raft, &dir, &access, Auth::Certificate), false).await;
    let mut conn = OneConnection::open_member(addr.port(), 3).await;
    let (status, _) = conn
        .send(Method::POST, "/raft/append", append_body(1000, 3))
        .await;
    assert_eq!(status, 403, "a revoked member's certificate");
}

/// Forward from a learner just added through membership is admitted (not refused as a non-member).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_from_a_just_added_learner_is_admitted() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    admit_learner(&raft, &access, 3).await;
    let (addr, _) = serve_tls(raft_app(&raft, &dir, &access, Auth::Certificate), false).await;
    let mut conn = OneConnection::open_member(addr.port(), 3).await;
    let (status, _) = conn
        .send(Method::POST, "/raft/forward", FORWARD_DELETE)
        .await;
    assert!(
        status != StatusCode::FORBIDDEN && status != StatusCode::UNAUTHORIZED,
        "a learner's forward is admitted, got {status}"
    );
}

/// A started member that was never formed and has no committed membership, given `admit` as its
/// founders (`Cluster::admit_before_membership`). It is uninitialized, as a joiner is before its first
/// message from the leader.
async fn uninitialized(tmp: &Path, admit: &[u64]) -> (Arc<Directory>, TalaanRaft, Arc<Access>) {
    let store = talaan_store_redb::RedbStore::open(&tmp.join("talaan.redb")).unwrap();
    let cluster = Cluster::new(5)
        .with_release("0.7.0", "0.7.0")
        .admit_before_membership(admit.iter().copied());
    let dir = Arc::new(
        Directory::new(
            Arc::new(store),
            vec![],
            SUFFIX,
            "cn=admin,dc=example,dc=org",
            "pw",
        )
        .unwrap()
        .with_consensus(cluster.consensus()),
    );
    let net = LocalNetwork::default();
    let raft = cluster.start(dir.clone(), tmp, net).await.unwrap();
    (dir, raft, cluster.access())
}

/// An uninitialized member admits a certificate only for an id it was given as a founder. Until a
/// membership is committed it admits no other certificate peer, so a joiner refuses a non-founder.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_uninitialized_member_admits_only_its_founders() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = uninitialized(tmp.path(), &[1]).await;
    let (addr, _) = serve_tls(raft_app(&raft, &dir, &access, Auth::Certificate), false).await;
    // Member 2 has a valid certificate and is not a founder: refused.
    let mut outsider = OneConnection::open_member(addr.port(), 2).await;
    let (status, _) = outsider.send(Method::GET, "/raft/status", "").await;
    assert_eq!(status, 403, "a non-founder certificate is refused");
    // Member 1 is a founder: admitted.
    let mut founder = OneConnection::open_member(addr.port(), 1).await;
    let (status, _) = founder.send(Method::GET, "/raft/status", "").await;
    assert_eq!(status, 200, "a founder certificate is admitted");
}

/// Waits until `access` has applied the removal of `id` (the state machine has written it).
async fn wait_removed(access: &Access, id: u64) {
    tokio::time::timeout(Duration::from_secs(20), async {
        while !access.is_removed(id) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the removal was never applied");
}

/// Waits until the store at `tmp` can be opened again, i.e. the stopped member's tasks let go of it.
async fn wait_store_free(tmp: &Path) {
    tokio::time::timeout(Duration::from_secs(20), async {
        while talaan_store_redb::RedbStore::open(&tmp.join("talaan.redb")).is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the stopped member never released its store");
}

/// Starts one member on `tmp` from its files, without forming it: the restart half of `single_member`.
async fn restart_single(tmp: &Path) -> (Arc<Directory>, TalaanRaft, Arc<Access>) {
    let store = talaan_store_redb::RedbStore::open(&tmp.join("talaan.redb")).unwrap();
    let net = LocalNetwork::default();
    let cluster = Cluster::new(1).with_release("0.7.0", "0.7.0");
    let dir = Arc::new(
        Directory::new(
            Arc::new(store),
            vec![],
            SUFFIX,
            "cn=admin,dc=example,dc=org",
            "pw",
        )
        .unwrap()
        .with_consensus(cluster.consensus()),
    );
    let raft = cluster.start(dir.clone(), tmp, net.clone()).await.unwrap();
    net.add(1, raft.clone());
    (dir, raft, cluster.access())
}

/// A member removed by a committed membership change, never revoked, is refused on every Raft route.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_members_certificate_is_refused_without_a_revoke() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    admit_learner(&raft, &access, 3).await;
    talaan_raft::remove_member(&raft, 3).await.unwrap();
    wait_removed(&access, 3).await;
    assert!(!access.is_revoked(3), "a removal is not a revoke");
    let (addr, _) = serve_tls(raft_app(&raft, &dir, &access, Auth::Certificate), false).await;
    let mut conn = OneConnection::open_member(addr.port(), 3).await;
    for (what, path, body) in [
        ("append", "/raft/append", append_body(1000, 3)),
        ("vote", "/raft/vote", vote_body(1000, 3)),
        ("snapshot", "/raft/snapshot", snapshot_body(1000, 3)),
    ] {
        let (status, _) = conn.send(Method::POST, path, body).await;
        assert_eq!(status, 403, "a removed member's {what}");
    }
}

/// A removed member can still be revoked afterwards: the Revoke commits, the id stays removed, and
/// its certificate is refused on the forward route as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_member_can_be_revoked_after_the_removal() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    admit_learner(&raft, &access, 3).await;
    talaan_raft::remove_member(&raft, 3).await.unwrap();
    wait_removed(&access, 3).await;
    wait_membership_committed(&raft).await;
    talaan_raft::revoke_member(&raft, &access, 3).await.unwrap();
    assert!(access.is_revoked(3), "the Revoke applied");
    assert!(access.is_removed(3), "the removal is kept");
    // Idempotent once revoked, as for any id.
    talaan_raft::revoke_member(&raft, &access, 3).await.unwrap();
    let (addr, _) = serve_tls(raft_app(&raft, &dir, &access, Auth::Certificate), false).await;
    let mut conn = OneConnection::open_member(addr.port(), 3).await;
    let (status, _) = conn
        .send(Method::POST, "/raft/forward", FORWARD_DELETE)
        .await;
    assert_eq!(status, 403, "a revoked and removed member's forward");
}

/// A removed id cannot be added again: the refusal names the removal, before any release check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_id_cannot_be_added_again() {
    let tmp = tempfile::tempdir().unwrap();
    let (_dir, raft, access) = single_member(tmp.path()).await;
    admit_learner(&raft, &access, 3).await;
    talaan_raft::remove_member(&raft, 3).await.unwrap();
    wait_removed(&access, 3).await;
    let Err(err) = talaan_raft::add_member(&raft, &access, 3, member_entry(3), true).await else {
        panic!("re-adding a removed id was accepted");
    };
    assert!(
        matches!(&err, MemberError::Refused(m) if m.contains("removed")),
        "a refusal that names the removal, got {err:?}"
    );
}

/// A removed member's certificate is refused on the forward route in both certificate-admitting
/// modes when no bearer is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_members_forward_is_refused_in_each_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    admit_learner(&raft, &access, 3).await;
    talaan_raft::remove_member(&raft, 3).await.unwrap();
    wait_removed(&access, 3).await;
    for auth in [Auth::Certificate, Auth::Either] {
        let (addr, _) = serve_tls(raft_app(&raft, &dir, &access, auth), false).await;
        let mut conn = OneConnection::open_member(addr.port(), 3).await;
        let (status, _) = conn
            .send_cert_only(Method::POST, "/raft/forward", FORWARD_DELETE)
            .await;
        assert_eq!(status, 403, "a removed member's forward in {auth:?}");
    }
}

/// The lag case: a member that committed a membership admits a certificate for a leader its
/// membership does not list yet. Only an id a committed change removed is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_committed_member_admits_a_leader_its_membership_lacks() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    let (addr, _) = serve_tls(raft_app(&raft, &dir, &access, Auth::Certificate), false).await;
    let mut conn = OneConnection::open_member(addr.port(), 9).await;
    let (status, _) = conn
        .send(Method::POST, "/raft/append", append_body(1000, 9))
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a leader the membership lacks is admitted"
    );
}

/// The removal is persisted: after a restart it is refused before any new membership is applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_survives_a_restart() {
    let tmp = tempfile::tempdir().unwrap();
    {
        let (_dir, raft, access) = single_member(tmp.path()).await;
        admit_learner(&raft, &access, 3).await;
        talaan_raft::remove_member(&raft, 3).await.unwrap();
        wait_removed(&access, 3).await;
        raft.shutdown().await.unwrap();
    }
    wait_store_free(tmp.path()).await;
    let (dir, raft, access) = restart_single(tmp.path()).await;
    assert!(access.is_removed(3), "the removal is restored on open");
    let (addr, _) = serve_tls(raft_app(&raft, &dir, &access, Auth::Certificate), false).await;
    let mut conn = OneConnection::open_member(addr.port(), 3).await;
    let (status, _) = conn
        .send(Method::POST, "/raft/append", append_body(1000, 3))
        .await;
    assert_eq!(
        status, 403,
        "a removed member is still refused after a restart"
    );
}

/// Either mode: a removed id is refused with a certificate alone, and admitted with the cluster secret
/// (`refuse_revoked` is for revokes only; the bearer is the documented gap, see the CHANGELOG).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn either_mode_admits_a_removed_id_only_with_the_secret() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    admit_learner(&raft, &access, 3).await;
    talaan_raft::remove_member(&raft, 3).await.unwrap();
    wait_removed(&access, 3).await;
    let (addr, _) = serve_tls(raft_app(&raft, &dir, &access, Auth::Either), false).await;
    let mut conn = OneConnection::open_member(addr.port(), 3).await;
    let (status, _) = conn
        .send_cert_only(Method::POST, "/raft/append", append_body(1000, 3))
        .await;
    assert_eq!(
        status, 403,
        "a removed id with a certificate only is refused"
    );
    let (status, _) = conn
        .send(Method::POST, "/raft/append", append_body(1000, 3))
        .await;
    assert_eq!(
        status, 200,
        "a removed id with the cluster secret is admitted in Either"
    );
}

/// The SPKI digest and pin of a PEM certificate (the first one in `pem`).
fn key_of(pem: &str) -> ([u8; 32], String) {
    use sha2::Digest;
    use x509_parser::prelude::{FromDer, X509Certificate};
    let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
    let (_, cert) = X509Certificate::from_der(der.as_ref()).unwrap();
    let digest: [u8; 32] = sha2::Sha256::digest(cert.public_key().raw).into();
    let pin = tls::spki_pin(der.as_ref()).unwrap();
    (digest, pin)
}

/// F6 part 2 (T16): once member 2 is added with the pin of its certificate, a second certificate for id 2
/// (same URI SAN, another key) is refused on every Raft route, and the bound certificate is not. The
/// refusal happens in the gate, before any handler (so for vote, prevote, append, snapshot and forward).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_duplicate_certificate_for_an_added_id_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    let bound = common::pki().member(2);
    let duplicate = common::pki().duplicate_of_2.clone();
    let (bound_key, pin) = key_of(&bound.cert_pem);
    let (dup_key, dup_pin) = key_of(&duplicate.cert_pem);
    assert_ne!(pin, dup_pin, "the duplicate must hold another key");
    let entry = Member {
        raft_url: "local://2".into(),
        ldap_url: "ldap://n2:389".into(),
        api_url: "http://n2:8080".into(),
        spki: Some(pin),
    };
    // A non-blocking learner add: add_member's blocking catch-up needs a reachable member 2.
    raft.add_learner(2, entry, false).await.unwrap();
    wait_membership_committed(&raft).await;
    within(async {
        while !access.admits_forward(2) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    let http = reqwest::Client::new();
    let protocol = |path: &str| {
        [
            "/raft/append",
            "/raft/vote",
            "/raft/prevote",
            "/raft/snapshot",
            "/raft/forward",
        ]
        .contains(&path)
    };
    for (label, key, want_refused) in [("bound", bound_key, false), ("duplicate", dup_key, true)] {
        let peer = PeerIdentity {
            id: 2,
            not_after: 4_000_000_000,
            spki: key,
        };
        let addr = serve_plain(
            raft_app(&raft, &dir, &access, Auth::Certificate),
            Some(peer),
        )
        .await;
        for (method, path, body) in every_raft_route().into_iter().filter(|r| protocol(r.1)) {
            let mut r = http.request(method.clone(), format!("http://{addr}{path}"));
            if body {
                r = r.body("{}");
            }
            let got = r.send().await.unwrap().status();
            assert_eq!(
                got == StatusCode::FORBIDDEN,
                want_refused,
                "{label} certificate, {method} {path}: got {got}"
            );
        }
    }
}

/// Rebinding (`rebind_member`, the renewal path): after a rebind to a new key's pin commits, the new key is
/// the one admitted for id 2 and the old key no longer is. A removed id cannot be rebound (the removed set
/// never clears), so its rebind is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rebind_moves_the_key_and_a_removed_id_cannot_be_rebound() {
    let tmp = tempfile::tempdir().unwrap();
    let (_dir, raft, access) = single_member(tmp.path()).await;
    let old = common::pki().member(2);
    let new = common::pki().duplicate_of_2.clone();
    let (old_key, old_pin) = key_of(&old.cert_pem);
    let (new_key, new_pin) = key_of(&new.cert_pem);
    let entry = Member {
        raft_url: "local://2".into(),
        ldap_url: "ldap://n2:389".into(),
        api_url: "http://n2:8080".into(),
        spki: Some(old_pin),
    };
    raft.add_learner(2, entry, false).await.unwrap();
    wait_membership_committed(&raft).await;
    assert!(access.key_matches(2, &old_key));
    talaan_raft::rebind_member(&raft, &access, 2, new_pin.clone())
        .await
        .unwrap();
    within(async {
        while pin_of(&raft, 2).as_deref() != Some(new_pin.as_str()) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        access.key_matches(2, &new_key),
        "the new key is admitted after the rebind"
    );
    assert!(
        !access.key_matches(2, &old_key),
        "the old key must be refused after the rebind"
    );

    talaan_raft::remove_member(&raft, 2).await.unwrap();
    within(async {
        while !access.is_removed(2) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    let err = talaan_raft::rebind_member(&raft, &access, 2, new_pin)
        .await
        .unwrap_err();
    assert!(matches!(err, MemberError::Refused(_)), "got {err:?}");
}

/// The SPKI pin the effective membership holds for member `id`.
fn pin_of(raft: &TalaanRaft, id: u64) -> Option<String> {
    let m = raft.metrics();
    let m = WatchReceiver::borrow_watched(&m);
    m.membership_config
        .membership()
        .get_node(&id)
        .and_then(|n| n.spki.clone())
}

/// In `Certificate` mode `add_member` refuses an id with no key pin, and checks it after the release
/// gate (so a member with no release is still refused for that reason). The router sets the mode.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn add_member_in_certificate_mode_needs_a_key_pin() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    let _router = raft_app(&raft, &dir, &access, Auth::Certificate);
    assert!(access.certificate_only());
    let unpinned = Member {
        raft_url: "https://localhost:9".into(),
        ldap_url: "ldap://n2:389".into(),
        api_url: String::new(),
        spki: None,
    };
    let err = talaan_raft::add_member(&raft, &access, 2, unpinned.clone(), false)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, MemberError::Refused(m) if m.contains("no release")),
        "no release is refused first: {err:?}"
    );
    access.observe_release(2, Some("0.7.0".into()));
    let err = talaan_raft::add_member(&raft, &access, 2, unpinned, false)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, MemberError::Refused(m) if m.contains("key pin")),
        "an unpinned add is refused in certificate mode: {err:?}"
    );
}

/// `Either` is not `Certificate`: an add without a pin is not refused for the missing pin (it stays
/// unbound, warned and counted). The add blocks on the joiner's catch-up, so only the refusal is checked,
/// within a short window. The bearer path is unchanged: the existing `each_mode_admits_exactly_its_credentials`
/// covers it per mode.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn either_mode_add_without_a_pin_is_not_refused_for_the_pin() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    let _router = raft_app(&raft, &dir, &access, Auth::Either);
    assert!(!access.certificate_only());
    access.observe_release(2, Some("0.7.0".into()));
    let unpinned = Member {
        raft_url: "https://localhost:9".into(),
        ldap_url: "ldap://n2:389".into(),
        api_url: String::new(),
        spki: None,
    };
    let outcome = tokio::time::timeout(
        Duration::from_secs(3),
        talaan_raft::add_member(&raft, &access, 2, unpinned, false),
    )
    .await;
    if let Ok(Err(MemberError::Refused(m))) = &outcome {
        assert!(!m.contains("key pin"), "Either must not require a pin: {m}");
    }
}

/// In `Either` a key is optional, but a pin that is given is still enforced. A bound
/// id refuses another key on the Raft routes, and admits its own key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn either_mode_still_enforces_a_pin_it_is_given() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    let bound = common::pki().member(2);
    let other = common::pki().duplicate_of_2.clone();
    let (bound_key, pin) = key_of(&bound.cert_pem);
    let (other_key, _) = key_of(&other.cert_pem);
    raft.add_learner(
        2,
        Member {
            raft_url: "local://2".into(),
            ldap_url: "ldap://n2:389".into(),
            api_url: "http://n2:8080".into(),
            spki: Some(pin),
        },
        false,
    )
    .await
    .unwrap();
    wait_membership_committed(&raft).await;
    within(async {
        while pin_of(&raft, 2).is_none() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    let http = reqwest::Client::new();
    for (label, key, refused) in [("bound", bound_key, false), ("other", other_key, true)] {
        let peer = PeerIdentity {
            id: 2,
            not_after: 4_000_000_000,
            spki: key,
        };
        let addr = serve_plain(raft_app(&raft, &dir, &access, Auth::Either), Some(peer)).await;
        let got = http
            .post(format!("http://{addr}/raft/vote"))
            .body("{}")
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(
            got == StatusCode::FORBIDDEN,
            refused,
            "{label} key in Either mode: got {got}"
        );
    }
}
