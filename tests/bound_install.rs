//! End to end: a member that catches up from a snapshot keeps the key pin of every member, and its
//! Raft routes then admit the bound certificate and refuse a certificate for the same id with another key.

mod common;

use axum::Extension;
use axum::http::StatusCode;
use openraft::rt::WatchReceiver;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use talaan_core::{Directory, Entry, Principal};
use talaan_raft::http::{Auth, HttpNetwork};
use talaan_raft::tls::PeerIdentity;
use talaan_raft::{Access, Cluster, Member, TalaanRaft};

const SUFFIX: &str = "dc=example,dc=org";
const SECRET: &str = "s3cret-bound-install-test";
const USERS: usize = 400;

struct Node {
    dir: Arc<Directory>,
    raft: TalaanRaft,
    access: Arc<Access>,
    url: String,
}

async fn node(id: u64, tmp: &tempfile::TempDir) -> Node {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let store = talaan_store_redb::RedbStore::open(&tmp.path().join("talaan.redb")).unwrap();
    let cl = Cluster::new(id).with_snapshot_every(50);
    let dir = Arc::new(
        Directory::new(
            Arc::new(store),
            vec![],
            SUFFIX,
            "cn=admin,dc=example,dc=org",
            "pw",
        )
        .unwrap()
        .with_consensus(cl.consensus()),
    );
    let raft = cl
        .start(dir.clone(), tmp.path(), HttpNetwork::new(SECRET.into()))
        .await
        .unwrap();
    let access = cl.access();
    let app = talaan_raft::http::router(raft.clone(), SECRET.into(), access.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    std::mem::forget(cl);
    Node {
        dir,
        raft,
        access,
        url,
    }
}

fn member(n: &Node, id: u64, spki: Option<String>) -> Member {
    Member {
        raft_url: n.url.clone(),
        ldap_url: format!("ldap://n{id}:389"),
        api_url: String::new(),
        spki,
    }
}

fn count(dir: &Directory) -> usize {
    let f = talaan_core::domain::filter::parse("(objectClass=inetOrgPerson)").unwrap();
    dir.search(
        &Principal::Admin("cn=test".into()),
        SUFFIX,
        talaan_core::Scope::Sub,
        &f,
        &[],
        None,
    )
    .map(|v| v.len())
    .unwrap_or(0)
}

/// The SPKI digest and pin of a certificate (PEM).
fn key_of(pem: &str) -> ([u8; 32], String) {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    use sha2::Digest;
    use x509_parser::prelude::{FromDer, X509Certificate};
    let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
    let (_, cert) = X509Certificate::from_der(der.as_ref()).unwrap();
    (
        sha2::Sha256::digest(cert.public_key().raw).into(),
        talaan_raft::tls::spki_pin(der.as_ref()).unwrap(),
    )
}

/// The Raft and forward routers in certificate mode over `n`'s state, serving each request as `peer`.
async fn gated(n: &Node, peer: PeerIdentity) -> String {
    let app = talaan_raft::http::router_with_auth(
        n.raft.clone(),
        SECRET.into(),
        talaan_raft::http::DEFAULT_BODY_LIMIT,
        n.access.clone(),
        Auth::Certificate,
        talaan_raft::release_client(None).unwrap(),
    )
    .merge(talaan_raft::forward::router_with_auth(
        n.dir.clone(),
        SECRET.into(),
        talaan_raft::forward::FORWARD_BODY_LIMIT,
        n.access.clone(),
        Auth::Certificate,
    ))
    .layer(Extension(peer));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

async fn status_of(base: &str, path: &str) -> StatusCode {
    let client = reqwest::Client::new();
    client
        .post(format!("{base}{path}"))
        .body("{}")
        .send()
        .await
        .unwrap()
        .status()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshot_installed_member_keeps_the_pin_and_refuses_another_key() {
    let (t1, t2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = node(1, &t1).await;
    a.raft
        .initialize(BTreeMap::from([(1, member(&a, 1, None))]))
        .await
        .unwrap();
    let start = Instant::now();
    while talaan_raft::status(&a.raft).leader != Some(1) {
        assert!(start.elapsed() < Duration::from_secs(10), "no leader");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let d = a.dir.clone();
    tokio::task::spawn_blocking(move || {
        let t = Instant::now();
        while d.bootstrap(&[SUFFIX.to_string()]).is_err() {
            assert!(t.elapsed() < Duration::from_secs(10), "bootstrap");
            std::thread::sleep(Duration::from_millis(100));
        }
        let filler = "x".repeat(10_000);
        for i in 0..USERS {
            let uid = format!("u{i}");
            d.add(
                &Principal::Admin("cn=test".into()),
                Entry::new(format!("uid={uid},ou=people,{SUFFIX}"))
                    .with("objectClass", &["top", "inetOrgPerson"])
                    .with("uid", &[uid.as_str()])
                    .with("cn", &[uid.as_str()])
                    .with("sn", &[uid.as_str()])
                    .with("description", &[filler.as_str()]),
            )
            .unwrap();
        }
    })
    .await
    .unwrap();

    // Member 2 is bound to its certificate's key. It joins after the log was compacted, so it installs a snapshot.
    let bound = common::pki().member(2);
    let other = common::pki().duplicate_of_2.clone();
    let (bound_key, pin) = key_of(&bound.cert_pem);
    let (other_key, _) = key_of(&other.cert_pem);
    let b = node(2, &t2).await;
    a.raft
        .add_learner(2, member(&b, 2, Some(pin.clone())), false)
        .await
        .unwrap();
    let t = Instant::now();
    while count(&b.dir) < USERS {
        assert!(
            t.elapsed() < Duration::from_secs(60),
            "member 2 never caught up from the snapshot"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // The leader compacted its log below member 2's start, so member 2 could only catch up from a snapshot.
    let am = a.raft.metrics();
    let am = WatchReceiver::borrow_watched(&am);
    assert!(
        am.purged.is_some(),
        "the leader never purged its log: no snapshot path was exercised"
    );
    drop(am);

    // The installed membership carries the pin of member 2 (and none for member 1).
    let m = b.raft.metrics();
    let m = WatchReceiver::borrow_watched(&m);
    assert_eq!(
        m.membership_config
            .membership()
            .get_node(&2)
            .and_then(|n| n.spki.clone())
            .as_deref(),
        Some(pin.as_str()),
        "the snapshot dropped member 2's pin"
    );
    drop(m);

    // Member 2's gate, as it now stands after the install: the bound key is admitted, another key for id 2 is refused.
    let good = gated(
        &b,
        PeerIdentity {
            id: 2,
            not_after: 4_000_000_000,
            spki: bound_key,
        },
    )
    .await;
    let bad = gated(
        &b,
        PeerIdentity {
            id: 2,
            not_after: 4_000_000_000,
            spki: other_key,
        },
    )
    .await;
    for path in ["/raft/vote", "/raft/append"] {
        assert_ne!(
            status_of(&good, path).await,
            StatusCode::FORBIDDEN,
            "bound key refused on {path}"
        );
        assert_eq!(
            status_of(&bad, path).await,
            StatusCode::FORBIDDEN,
            "other key admitted on {path}"
        );
    }
}
