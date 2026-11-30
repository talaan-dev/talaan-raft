//! A member that joins after the log was compacted catches up from a snapshot over HTTP, even
//! when that snapshot is far larger than axum's default 2 MB body limit (Patrick's HIGH-2: the
//! snapshot used to be refused with 413, forever).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use talaan_core::{Directory, Entry, Principal};
use talaan_raft::{Cluster, Member, TalaanRaft, http::HttpNetwork};

const SUFFIX: &str = "dc=example,dc=org";
const SECRET: &str = "s3cret-late-joiner-test";
/// Enough users with a ~10 KB attribute each to make the snapshot well over 3 MB.
const USERS: usize = 400;

struct Node {
    dir: Arc<Directory>,
    raft: TalaanRaft,
    url: String,
    _server: tokio::task::JoinHandle<()>,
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
    let app = talaan_raft::http::router(raft.clone(), SECRET.into());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    std::mem::forget(cl);
    Node {
        dir,
        raft,
        url,
        _server: server,
    }
}

fn member(n: &Node, id: u64) -> Member {
    Member {
        raft_url: n.url.clone(),
        ldap_url: format!("ldap://n{id}:389"),
        api_url: String::new(),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_member_catches_up_from_a_snapshot_larger_than_2_mb() {
    let (t1, t2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = node(1, &t1).await;
    a.raft
        .initialize(BTreeMap::from([(1, member(&a, 1))]))
        .await
        .unwrap();
    let start = Instant::now();
    while talaan_raft::status(&a.raft).leader != Some(1) {
        assert!(start.elapsed() < Duration::from_secs(10), "no leader");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let d = a.dir.clone();
    tokio::task::spawn_blocking(move || {
        // A fresh leader may answer "catching up" until its first entry is applied.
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
    assert_eq!(count(&a.dir), USERS);

    // Member 2 joins long after the log was compacted (snapshots every 50 entries).
    let b = node(2, &t2).await;
    a.raft.add_learner(2, member(&b, 2), false).await.unwrap();
    let t = Instant::now();
    while count(&b.dir) < USERS {
        assert!(
            t.elapsed() < Duration::from_secs(60),
            "member 2 has {} of {USERS} users: it never caught up",
            count(&b.dir)
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(count(&b.dir), USERS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_smaller_body_limit_is_enforced() {
    let t = tempfile::tempdir().unwrap();
    let a = node(1, &t).await;
    let app = talaan_raft::http::router_with_body_limit(a.raft.clone(), SECRET.into(), 1024);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let r = reqwest::Client::new()
        .post(format!("{url}/raft/snapshot"))
        .bearer_auth(SECRET)
        .body(vec![b'x'; 4096])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);
}
