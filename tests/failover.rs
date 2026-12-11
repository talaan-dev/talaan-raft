//! Three members in one process: elect, write, fail over, restart, compare logs.

use openraft::rt::WatchReceiver;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use talaan_core::{DirError, Directory, DirectoryEvent, Entry, Principal};
use talaan_raft::{Cluster, Member, TalaanRaft, local::LocalNetwork};

const SUFFIX: &str = "dc=example,dc=org";

struct Node {
    id: u64,
    dir: Arc<Directory>,
    raft: TalaanRaft,
}

fn member(id: u64) -> Member {
    Member {
        raft_url: format!("local://{id}"),
        ldap_url: format!("ldap://n{id}:389"),
        api_url: format!("http://n{id}:8080"),

        spki: None,
    }
}

async fn boot_c(id: u64, data: &Path, net: &LocalNetwork) -> (Node, Cluster) {
    let store = talaan_store_redb::RedbStore::open(&data.join("talaan.redb")).unwrap();
    let cluster = Cluster::new(id).with_release("0.7.0", "0.7.0");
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
    let raft = cluster.start(dir.clone(), data, net.clone()).await.unwrap();
    net.add(id, raft.clone());
    (Node { id, dir, raft }, cluster)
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

/// Wait for a leader among `nodes` that accepts writes; return its index.
async fn leader(nodes: &[&Node]) -> usize {
    until("a writable leader", || {
        nodes.iter().position(|n| writable(&n.dir))
    })
    .await
}

fn writable(dir: &Directory) -> bool {
    // A harmless write probe: modifying a missing entry fails *after* the writable check.
    !matches!(
        dir.delete(&admin(), "cn=probe,dc=nowhere"),
        Err(DirError::Referral(_)) | Err(DirError::Unavailable(_))
    )
}

fn admin() -> Principal {
    Principal::Admin("cn=test".into())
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
async fn elect_write_fail_over_and_catch_up() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_env("TEST_LOG"))
        .with_test_writer()
        .try_init();
    let tmp: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let net = LocalNetwork::default();
    let mut nodes = Vec::new();
    let mut clusters = Vec::new();
    for (i, t) in tmp.iter().enumerate() {
        let (n, c) = boot_c(i as u64 + 1, t.path(), &net).await;
        nodes.push(n);
        clusters.push(c);
    }
    let all: BTreeMap<u64, Member> = (1..=3).map(|id| (id, member(id))).collect();
    // Every member forms the same cluster at start; only one initialisation takes effect.
    for n in &nodes {
        let c = talaan_raft::status(&n.raft);
        assert_eq!(c.leader, None);
    }
    for c in &clusters {
        c.form(all.clone()).await.unwrap();
    }

    // Elect, bootstrap through the leader, write.
    let l = leader(&nodes.iter().collect::<Vec<_>>()).await;
    let d = nodes[l].dir.clone();
    tokio::task::spawn_blocking(move || d.bootstrap(&[SUFFIX.to_string()]))
        .await
        .unwrap()
        .unwrap();
    write(&nodes[l].dir, "alice").await.unwrap();

    // A follower refers writes to the leader's LDAP URL.
    let f = (l + 1) % 3;
    match write(&nodes[f].dir, "mallory").await {
        Err(DirError::Referral(url)) => assert_eq!(url, member(nodes[l].id).ldap_url),
        other => panic!("expected a referral, got {other:?}"),
    }

    // Every member ends with the same log.
    let want = log(&nodes[l].dir);
    assert!(want.len() >= 4, "suffix, two OUs and alice");
    for n in &nodes {
        until("followers to catch up", || {
            (log(&n.dir) == want).then_some(())
        })
        .await;
    }

    // Kill the leader: the other two elect a new one and keep taking writes.
    let dead = nodes.remove(l);
    net.remove(dead.id);
    dead.raft.shutdown().await.unwrap();
    let dead_id = dead.id;
    drop(dead);
    let l2 = leader(&nodes.iter().collect::<Vec<_>>()).await;
    assert_ne!(nodes[l2].id, dead_id);
    write(&nodes[l2].dir, "bob").await.unwrap();
    let want = log(&nodes[l2].dir);
    for n in &nodes {
        until("survivors to agree", || (log(&n.dir) == want).then_some(())).await;
    }

    // The dead member restarts from its own files and catches up, without deposing the
    // healthy leader (pre-vote): the term and the leader stay the same.
    let before = talaan_raft::status(&nodes[l2].raft);
    let (back, back_cluster) = boot_c(dead_id, tmp[(dead_id - 1) as usize].path(), &net).await;
    let mut only_others = BTreeMap::new();
    only_others.insert(99, member(99));
    assert!(
        back_cluster.form(only_others).await.is_err(),
        "a member not in the list can't form"
    );
    until("the restarted member to catch up", || {
        (log(&back.dir) == want).then_some(())
    })
    .await;
    assert!(want.iter().any(|e| e.dn.starts_with("uid=bob")));
    tokio::time::sleep(Duration::from_secs(2)).await; // several election timeouts
    let after = talaan_raft::status(&nodes[l2].raft);
    if after.term != before.term {
        for n in nodes.iter().chain([&back]) {
            let m = n.raft.metrics();
            let m = m.borrow_watched();
            eprintln!(
                "DIAG node {} state {:?} term {} vote {} leader {:?} last_log {:?}",
                m.id, m.state, m.current_term, m.vote, m.current_leader, m.last_log_index
            );
        }
    }
    assert_eq!(
        (after.term, after.leader),
        (before.term, before.leader),
        "no needless election"
    );
    let st = talaan_raft::status(&back.raft);
    assert_eq!(st.voters, vec![1, 2, 3]);
    assert!(st.leader.is_some_and(|l| l != dead_id));
    assert!(!want.iter().any(|e| e.dn.starts_with("uid=mallory")));
}

/// Real sockets: members talk over HTTP; a member added late catches up from a snapshot
/// because the leader has already dropped the older Raft log.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn over_http_a_late_member_catches_up_from_a_snapshot() {
    const SECRET: &str = "s3cret-cluster";
    let tmp: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let mut nodes = Vec::new();
    let mut members = BTreeMap::new();
    for (i, t) in tmp.iter().enumerate() {
        let id = i as u64 + 1;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let store = talaan_store_redb::RedbStore::open(&t.path().join("talaan.redb")).unwrap();
        let cluster = Cluster::new(id)
            .with_snapshot_every(5)
            .with_release("0.7.0", "0.7.0");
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
        let net = talaan_raft::http::HttpNetwork::new(SECRET.into());
        let raft = cluster.start(dir.clone(), t.path(), net).await.unwrap();
        let app = talaan_raft::http::router(raft.clone(), SECRET.into(), cluster.access());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        members.insert(
            id,
            Member {
                raft_url: url,
                ldap_url: format!("ldap://n{id}:389"),
                api_url: String::new(),

                spki: None,
            },
        );
        nodes.push(Node { id, dir, raft });
    }

    // A wrong secret is refused.
    let r = reqwest::Client::new()
        .post(format!("{}/raft/vote", members[&1].raft_url))
        .bearer_auth("wrong")
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let r = reqwest::Client::new()
        .get(format!("{}/raft/status", members[&1].raft_url))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401, "status needs the secret too");

    // Two voters first; write enough that the old log is purged.
    let two: BTreeMap<u64, Member> = members
        .iter()
        .take(2)
        .map(|(k, v)| (*k, v.clone()))
        .collect();
    nodes[0].raft.initialize(two).await.unwrap();
    let l = leader(&nodes[..2].iter().collect::<Vec<_>>()).await;
    let d = nodes[l].dir.clone();
    tokio::task::spawn_blocking(move || d.bootstrap(&[SUFFIX.to_string()]))
        .await
        .unwrap()
        .unwrap();
    for i in 0..20 {
        write(&nodes[l].dir, &format!("user{i}")).await.unwrap();
    }
    until("the leader to purge old log entries", || {
        let m = nodes[l].raft.metrics();
        let p = m.borrow_watched().purged;
        p.is_some_and(|p| p.index > 0).then_some(())
    })
    .await;

    // Member 3 joins through the API and must be sent a snapshot. A follower sends us on to
    // the leader.
    let http = reqwest::Client::new();
    let add = serde_json::json!({ "id": 3, "member": members[&3] });
    let follower = &members[&nodes[1 - l].id].raft_url;
    let r = http
        .post(format!("{follower}/raft/members"))
        .bearer_auth(SECRET)
        .json(&add)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 409);
    let e: talaan_raft::MemberError = r.json().await.unwrap();
    assert_eq!(
        e,
        talaan_raft::MemberError::NotLeader(Some(members[&nodes[l].id].clone()))
    );
    let leader_url = &members[&nodes[l].id].raft_url;
    let r = http
        .post(format!("{leader_url}/raft/members"))
        .bearer_auth(SECRET)
        .json(&add)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let st: talaan_raft::Status = r.json().await.unwrap();
    assert_eq!(st.voters, vec![1, 2, 3]);
    let want = log(&nodes[l].dir);
    until("the late member to catch up", || {
        (log(&nodes[2].dir) == want).then_some(())
    })
    .await;
    assert!(
        nodes[2].raft.metrics().borrow_watched().snapshot.is_some(),
        "caught up via a snapshot"
    );

    // Remove it again; the other two keep taking writes. Unknown members are refused.
    let r = http
        .delete(format!("{leader_url}/raft/members/3"))
        .bearer_auth(SECRET)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let st: talaan_raft::Status = r.json().await.unwrap();
    assert_eq!(st.voters, vec![1, 2]);
    assert!(!st.members.contains_key(&3));
    let l = leader(&nodes[..2].iter().collect::<Vec<_>>()).await;
    write(&nodes[l].dir, "after-removal").await.unwrap();
    let url = &members[&nodes[l].id].raft_url;
    let r = http
        .delete(format!("{url}/raft/members/99"))
        .bearer_auth(SECRET)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 422);
}
