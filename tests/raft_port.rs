//! Raft on its own port, and moving a running cluster there: members first serve Raft on the
//! old (API) port and the new one, the leader rewrites each member's `raft_url`
//! (`PUT /raft/members/{id}`), then the old port stops answering Raft and writes still replicate.

use axum::{extract::Request, http::StatusCode, middleware::Next, response::IntoResponse};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use talaan_core::{DirError, Directory, DirectoryEvent, Entry, Principal};
use talaan_raft::{Cluster, Member, Status, TalaanRaft, http::HttpNetwork};

const SUFFIX: &str = "dc=example,dc=org";
const SECRET: &str = "s3cret-cluster-port";

struct Node {
    dir: Arc<Directory>,
    raft: TalaanRaft,
    /// The new Raft-only port.
    raft_url: String,
    /// The old port (API + Raft in 0.4); `closed` turns its /raft/* off.
    api_url: String,
}

fn admin() -> Principal {
    Principal::Admin("cn=test".into())
}

async fn until<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn writable(dir: &Directory) -> bool {
    !matches!(
        dir.delete(&admin(), "cn=probe,dc=nowhere"),
        Err(DirError::Referral(_)) | Err(DirError::Unavailable(_))
    )
}

fn log(dir: &Directory) -> Vec<DirectoryEvent> {
    dir.store().events_after(0, usize::MAX).unwrap()
}

async fn write(dir: &Arc<Directory>, uid: &str) -> Result<DirectoryEvent, DirError> {
    let dir = dir.clone();
    let e = Entry::new(format!("uid={uid},ou=people,{SUFFIX}"))
        .with("objectClass", &["top", "inetOrgPerson"])
        .with("uid", &[uid])
        .with("cn", &[uid])
        .with("sn", &[uid]);
    tokio::task::spawn_blocking(move || dir.add(&admin(), e))
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn raft_moves_to_its_own_port() {
    let tmp: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let closed = Arc::new(AtomicBool::new(false));
    let mut nodes = Vec::new();
    for (i, t) in tmp.iter().enumerate() {
        let id = i as u64 + 1;
        let store = talaan_store_redb::RedbStore::open(&t.path().join("talaan.redb")).unwrap();
        let cluster = Cluster::new(id);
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
        let raft = cluster
            .start(dir.clone(), t.path(), HttpNetwork::new(SECRET.into()))
            .await
            .unwrap();
        let app = talaan_raft::http::router(raft.clone(), SECRET.into(), cluster.access());
        // The new port: Raft only.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let raft_url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(axum::serve(l, app.clone()).into_future());
        // The old port, as in 0.4: Raft next to the API, until `closed`.
        let c = closed.clone();
        let old = app.layer(axum::middleware::from_fn(move |r: Request, n: Next| {
            let c = c.clone();
            async move {
                if c.load(Ordering::SeqCst) {
                    StatusCode::NOT_FOUND.into_response()
                } else {
                    n.run(r).await
                }
            }
        }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(axum::serve(l, old).into_future());
        nodes.push(Node {
            dir,
            raft,
            raft_url,
            api_url,
        });
    }
    let member = |n: &Node, raft_url: &str| Member {
        raft_url: raft_url.into(),
        ldap_url: "ldap://x:389".into(),
        api_url: n.api_url.clone(),

        spki: None,
    };

    // A 0.4-style cluster: Raft on the API port.
    let old: BTreeMap<u64, Member> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (i as u64 + 1, member(n, &n.api_url)))
        .collect();
    nodes[0].raft.initialize(old).await.unwrap();
    let l = until("a leader", || nodes.iter().position(|n| writable(&n.dir))).await;
    let d = nodes[l].dir.clone();
    tokio::task::spawn_blocking(move || d.bootstrap(&[SUFFIX.to_string()]))
        .await
        .unwrap()
        .unwrap();
    write(&nodes[l].dir, "before").await.unwrap();

    // Move every member to its Raft port, through the leader's API.
    let http = reqwest::Client::new();
    for (i, n) in nodes.iter().enumerate() {
        let id = i as u64 + 1;
        let r = http
            .put(format!("{}/raft/members/{id}", nodes[l].raft_url))
            .bearer_auth(SECRET)
            .json(&member(n, &n.raft_url))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            200,
            "move member {id}: {}",
            r.text().await.unwrap()
        );
    }
    let st: Status = http
        .get(format!("{}/raft/status", nodes[l].raft_url))
        .bearer_auth(SECRET)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    for (i, n) in nodes.iter().enumerate() {
        assert_eq!(st.members[&(i as u64 + 1)].raft_url, n.raft_url);
    }
    assert_eq!(st.voters, vec![1, 2, 3], "still three voters");

    // On a follower, a move is answered with the leader (409), before anything else.
    let f = (0..3).find(|i| *i != l).unwrap();
    let r = http
        .put(format!("{}/raft/members/1", nodes[f].raft_url))
        .bearer_auth(SECRET)
        .json(&member(&nodes[0], &nodes[0].raft_url))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 409, "a follower names the leader");
    let e: talaan_raft::MemberError = r.json().await.unwrap();
    match e {
        talaan_raft::MemberError::NotLeader(Some(m)) => assert_eq!(m.raft_url, nodes[l].raft_url),
        other => panic!("expected NotLeader with the leader, got {other:?}"),
    }
    // A raft_url that is not a URL is refused.
    let r = http
        .put(format!("{}/raft/members/1", nodes[l].raft_url))
        .bearer_auth(SECRET)
        .json(&member(&nodes[0], "not a url"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 422);

    // An unknown member can't be "moved"; a wrong secret is refused.
    let r = http
        .put(format!("{}/raft/members/9", nodes[l].raft_url))
        .bearer_auth(SECRET)
        .json(&member(&nodes[0], "http://elsewhere:1"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 422);
    let r = http
        .put(format!("{}/raft/members/1", nodes[l].raft_url))
        .bearer_auth("wrong")
        .json(&member(&nodes[0], "http://elsewhere:1"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    // The old port stops answering Raft; the cluster keeps replicating over the new one.
    closed.store(true, Ordering::SeqCst);
    let start = Instant::now();
    let mut done = 0;
    let mut elections = 0;
    let mut last = l;
    while done < 5 {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "writes after the move never settled"
        );
        let now = until("a leader", || nodes.iter().position(|n| writable(&n.dir))).await;
        if now != last {
            elections += 1;
            last = now;
        }
        match write(&nodes[now].dir, &format!("after{done}")).await {
            Ok(_) => done += 1,
            Err(DirError::Referral(_)) | Err(DirError::Unavailable(_)) => {}
            Err(e) => panic!("write: {e:?}"),
        }
    }
    // The leader keeps its connections to the old addresses until they fail; then one election
    // (the new leader connects to the new ones). Writes pause about a second, once.
    assert!(
        elections <= 1,
        "{elections} leader changes after closing the old port"
    );
    let want = log(&nodes[last].dir).len();
    until("every member to have every write", || {
        nodes
            .iter()
            .all(|n| log(&n.dir).len() == want)
            .then_some(())
    })
    .await;
}

#[test]
fn client_trusts_only_the_given_ca() {
    let pem = include_bytes!("fixtures/test-ca.pem");
    assert!(talaan_raft::http::client(Some(pem)).is_ok());
    assert!(talaan_raft::http::client(None).is_ok());
    assert!(talaan_raft::http::client_builder(Some(pem)).is_ok());
    let e = talaan_raft::http::client(Some(b"not a pem")).unwrap_err();
    assert!(e.contains("raft CA"), "{e}");
    assert!(talaan_raft::http::HttpNetwork::with_ca("s".into(), Some(b"")).is_err());
}
