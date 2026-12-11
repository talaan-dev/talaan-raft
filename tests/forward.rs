//! Write forwarding over HTTP: three members in one process, each serving the Raft routes and
//! `/raft/forward` on its own port. A write through any member lands once; a client reads its
//! own write back on the member it wrote to; across a leader's death a write is either
//! acknowledged once or reported as "may or may not"; a member that can reach no leader says so.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use talaan_core::{DirError, Directory, Entry, Principal, Scope};
use talaan_raft::{Cluster, Member, TalaanRaft, forward::HttpForwarder, http::HttpNetwork};

const SUFFIX: &str = "dc=example,dc=org";
const SECRET: &str = "s3cret-forwarding-test";

struct Node {
    dir: Arc<Directory>,
    raft: TalaanRaft,
    server: tokio::task::JoinHandle<()>,
    url: String,
}

fn admin() -> Principal {
    Principal::Admin("cn=test".into())
}

fn user(uid: &str) -> Entry {
    Entry::new(format!("uid={uid},ou=people,{SUFFIX}"))
        .with("objectClass", &["top", "inetOrgPerson"])
        .with("uid", &[uid])
        .with("cn", &[uid])
        .with("sn", &[uid])
}

/// A write as the adapters do it: on a blocking thread.
async fn add(dir: &Arc<Directory>, uid: &str) -> Result<(), DirError> {
    let (dir, e) = (dir.clone(), user(uid));
    tokio::task::spawn_blocking(move || dir.add(&admin(), e).map(|_| ()))
        .await
        .unwrap()
}

/// How many times `uid` was added, by the event log of `dir`.
fn adds(dir: &Directory, uid: &str) -> usize {
    let dn = format!("uid={uid},ou=people,{SUFFIX}");
    dir.store()
        .events_after(0, usize::MAX)
        .unwrap()
        .iter()
        .filter(|e| e.kind == talaan_core::EventKind::Added && e.dn.eq_ignore_ascii_case(&dn))
        .count()
}

fn found_here(dir: &Directory, uid: &str) -> bool {
    let f = talaan_core::domain::filter::parse(&format!("(uid={uid})")).unwrap();
    !dir.search(&admin(), SUFFIX, Scope::Sub, &f, &[], None)
        .unwrap()
        .is_empty()
}

/// Whether this member leads (from Raft's own view; a write probe would be forwarded, and
/// forwarding must not run on an async task).
fn leads(raft: &TalaanRaft) -> bool {
    let st = talaan_raft::status(raft);
    st.leader == Some(st.id)
}

async fn until<T>(what: &str, secs: u64, mut f: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(
            start.elapsed() < Duration::from_secs(secs),
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Three members, formed, with the suffix bootstrapped. Returns the nodes and the leader's index.
async fn cluster(tmp: &[tempfile::TempDir]) -> (Vec<Node>, usize) {
    let mut nodes = Vec::new();
    let mut members = BTreeMap::new();
    for (i, t) in tmp.iter().enumerate() {
        let id = i as u64 + 1;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let store = talaan_store_redb::RedbStore::open(&t.path().join("talaan.redb")).unwrap();
        let cl = Cluster::new(id);
        let fwd = HttpForwarder::new(cl.clone(), SECRET.into(), None).unwrap();
        let dir = Arc::new(
            Directory::new(
                Arc::new(store),
                vec![],
                SUFFIX,
                "cn=admin,dc=example,dc=org",
                "pw",
            )
            .unwrap()
            .with_consensus(cl.consensus())
            .with_forwarder(Arc::new(fwd)),
        );
        let raft = cl
            .start(dir.clone(), t.path(), HttpNetwork::new(SECRET.into()))
            .await
            .unwrap();
        let app = talaan_raft::http::router(raft.clone(), SECRET.into(), cl.access()).merge(
            talaan_raft::forward::router(dir.clone(), SECRET.into(), cl.access()),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        members.insert(
            id,
            Member {
                raft_url: url.clone(),
                ldap_url: format!("ldap://n{id}:389"),
                api_url: String::new(),

                spki: None,
            },
        );
        nodes.push(Node {
            dir,
            raft,
            server,
            url,
        });
        // Keep the Cluster alive for the node's lifetime (the Directory holds its consensus).
        std::mem::forget(cl);
    }
    nodes[0].raft.initialize(members).await.unwrap();
    let l = until("a leader", 20, || nodes.iter().position(|n| leads(&n.raft))).await;
    // A fresh leader answers "catching up" until it has applied its first entry: retry.
    let start = Instant::now();
    loop {
        let d = nodes[l].dir.clone();
        match tokio::task::spawn_blocking(move || d.bootstrap(&[SUFFIX.to_string()]))
            .await
            .unwrap()
        {
            Ok(()) => break,
            Err(DirError::Unavailable(_)) if start.elapsed() < Duration::from_secs(10) => {
                tokio::time::sleep(Duration::from_millis(100)).await
            }
            Err(e) => panic!("bootstrap: {e:?}"),
        }
    }
    (nodes, l)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_through_any_member_lands_once_and_reads_back_there() {
    let tmp: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (nodes, _) = cluster(&tmp).await;
    for (i, n) in nodes.iter().enumerate() {
        let uid = format!("via{i}");
        add(&n.dir, &uid)
            .await
            .unwrap_or_else(|e| panic!("write through member {}: {e:?}", i + 1));
        assert!(
            found_here(&n.dir, &uid),
            "read-your-writes on member {}",
            i + 1
        );
    }
    for (i, n) in nodes.iter().enumerate() {
        until("every write on every member", 10, || {
            (0..3)
                .all(|w| adds(&n.dir, &format!("via{w}")) == 1)
                .then_some(())
        })
        .await;
        for w in 0..3 {
            assert_eq!(
                adds(&n.dir, &format!("via{w}")),
                1,
                "member {} has via{w} once",
                i + 1
            );
        }
    }
    // The leader's own refusals come back as they are, not as "unavailable".
    let f = nodes.iter().position(|n| !leads(&n.raft)).unwrap();
    let e = add(&nodes[f].dir, "via0").await.unwrap_err();
    assert!(matches!(e, DirError::AlreadyExists), "{e:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn across_a_leaders_death_a_write_is_acked_once_or_reported_unsure() {
    let tmp: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (nodes, l) = cluster(&tmp).await;
    let f = (0..3).find(|i| *i != l).unwrap();
    let (mut acked, mut unsure, mut refused) = (vec![], vec![], vec![]);
    for i in 0..40 {
        if i == 10 {
            // The leader dies: its port refuses, its Raft stops.
            nodes[l].server.abort();
            nodes[l].raft.shutdown().await.unwrap();
        }
        let uid = format!("w{i}");
        match add(&nodes[f].dir, &uid).await {
            Ok(()) => acked.push(uid),
            Err(DirError::Unavailable(m)) if m.contains("may or may not") => unsure.push(uid),
            Err(DirError::Unavailable(_)) => refused.push(uid),
            Err(e) => panic!("{uid}: unexpected {e:?}"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        acked.len() >= 20,
        "most writes went through: {acked:?} / unsure {unsure:?} / refused {refused:?}"
    );
    let alive: Vec<&Node> = nodes
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != l)
        .map(|(_, n)| n)
        .collect();
    until("a new leader", 20, || {
        alive.iter().any(|n| leads(&n.raft)).then_some(())
    })
    .await;
    for n in &alive {
        until("acked writes everywhere", 10, || {
            acked.iter().all(|u| adds(&n.dir, u) == 1).then_some(())
        })
        .await;
        for i in 0..40 {
            assert!(
                adds(&n.dir, &format!("w{i}")) <= 1,
                "w{i} landed twice on {}",
                n.url
            );
        }
        for u in &refused {
            assert_eq!(
                adds(&n.dir, u),
                0,
                "{u} was refused cleanly, so it must not be there"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_reaches_no_leader_says_so_quickly() {
    let tmp: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (nodes, l) = cluster(&tmp).await;
    let f = (0..3).find(|i| *i != l).unwrap();
    for (i, n) in nodes.iter().enumerate() {
        if i != f {
            n.server.abort();
            n.raft.shutdown().await.unwrap();
        }
    }
    let t = Instant::now();
    let e = add(&nodes[f].dir, "lonely").await.unwrap_err();
    assert!(matches!(e, DirError::Unavailable(_)), "{e:?}");
    assert!(
        t.elapsed() < Duration::from_secs(8),
        "took {:?}",
        t.elapsed()
    );
    assert_eq!(adds(&nodes[f].dir, "lonely"), 0);
}
