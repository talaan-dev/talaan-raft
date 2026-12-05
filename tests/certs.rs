//! Per-member certificates on the Raft listener: the handshake, the revoke-mid-connection check on
//! both routers, and the version gate on membership (design 2.4, 2.10, 2.11, 5.0 items 2 to 4).
//!
//! The certificates are test-only, made once with openssl (tests/fixtures/certs): one root, a
//! server leaf for localhost, and member leaves 7 and 8 with URI SANs in cluster
//! 6f1c2f5e-8d7a-4c3b-9a21-0e5d7b8c9a10.

use axum::Extension;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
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
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use talaan_core::Directory;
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

fn roots() -> Arc<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(&fixture("root.pem")).unwrap())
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
    let chain = vec![CertificateDer::from_pem_slice(&fixture(&format!("{member}.pem"))).unwrap()];
    let key = PrivateKeyDer::from_pem_slice(&fixture(&format!("{member}.key"))).unwrap();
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
    (dir, raft, cluster.access())
}

/// Serve the Raft routers over TLS. Each connection gets the identity of its client certificate as a
/// request extension, as the server binary does. Returns the address and the number of connections.
async fn serve_tls(app: axum::Router) -> (SocketAddr, Arc<AtomicUsize>) {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoke_applied_mid_connection_refuses_the_next_request() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = single_member(tmp.path()).await;
    let app = talaan_raft::http::router(raft.clone(), SECRET.into(), access.clone()).merge(
        talaan_raft::forward::router(dir, SECRET.into(), access.clone()),
    );
    let (addr, accepted) = serve_tls(app).await;

    // Member 7 is a member of the cluster; its certificate is the one the client presents.
    let identity = [fixture("member7.key"), fixture("member7.pem")].concat();
    let client = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(&fixture("root.pem")).unwrap()])
        .identity(reqwest::Identity::from_pem(&identity).unwrap())
        .build()
        .unwrap();
    let status_url = format!("https://localhost:{}/raft/status", addr.port());
    let forward_url = format!("https://localhost:{}/raft/forward", addr.port());

    let first = client
        .get(&status_url)
        .bearer_auth(SECRET)
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 200, "a live, unrevoked member is served");
    let st: talaan_raft::Status = first.json().await.unwrap();
    assert_eq!(
        st.release.as_deref(),
        Some("0.7.0"),
        "status reports the member's release"
    );

    talaan_raft::revoke_member(&raft, &access, 7).await.unwrap();
    assert!(access.is_revoked(7));

    // The same connection (one accepted socket for both requests) now gets 403 on both routers.
    let second = client
        .get(&status_url)
        .bearer_auth(SECRET)
        .send()
        .await
        .unwrap();
    assert_eq!(second.status(), 403);
    assert!(second.text().await.unwrap().contains("removed"));
    let forwarded = client
        .post(&forward_url)
        .bearer_auth(SECRET)
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(
        forwarded.status(),
        403,
        "the forward route refuses a removed member too"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "both requests used one connection"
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
