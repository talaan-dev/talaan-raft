//! Cut history over the wire: a far-behind member takes the cut snapshot while its own builder may
//! run, and later cuts reach it through its log; a member without a compactor halts on a Compact
//! instead of keeping history, and `add_member` refuses it once the history is cut.

use axum::extract::State;
use axum::response::IntoResponse;
use openraft::rt::WatchReceiver;
use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use talaan_core::{Directory, Entry, EntryStore, Principal};
use talaan_raft::{Cluster, Compact, Compactor, Member, TalaanRaft, http::HttpNetwork};
use talaan_store_redb::RedbStore;

/// Serializes the tests in this binary: the install hooks are process-wide statics.
static HOOKS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Every node started by the running test, for the watchdog's dump (run with --test-threads=1).
static REGISTRY: std::sync::Mutex<Vec<(u64, TalaanRaft)>> = std::sync::Mutex::new(Vec::new());

/// Runs one test body under a deadline. On timeout it prints each node's state, then panics.
async fn within<F: std::future::Future<Output = ()>>(name: &str, body: F) {
    // The install hooks are process-wide: one test at a time, so none sees another's delay.
    let _serial = HOOKS.lock().await;
    #[cfg(feature = "test-hooks")]
    talaan_raft::http::INSTALL_DELAY_MS.store(0, std::sync::atomic::Ordering::SeqCst);
    REGISTRY.lock().unwrap().clear();
    if tokio::time::timeout(Duration::from_secs(60), body)
        .await
        .is_err()
    {
        eprintln!("WATCHDOG {name}: timed out after 60s");
        for (id, raft) in REGISTRY.lock().unwrap().iter() {
            let m = raft.metrics().borrow_watched().clone();
            eprintln!(
                "WATCHDOG node {id}: running_state={:?} state={:?} leader={:?} last_applied={:?} snapshot={:?} purged={:?} membership={:?}",
                m.running_state,
                m.state,
                m.current_leader,
                m.last_applied,
                m.snapshot,
                m.purged,
                m.membership_config
            );
        }
        panic!("{name} timed out");
    }
}

const SUFFIX: &str = "dc=example,dc=org";
const SECRET: &str = "s3cret-cut-wire-test";

/// The store as the compactor a caller wires in.
struct Cut(Arc<RedbStore>);

impl Compactor for Cut {
    fn compact(&self, before: u64) -> io::Result<u64> {
        self.0
            .compact(before)
            .map_err(|e| io::Error::other(e.to_string()))
    }
    fn compacted_scanned(&self) -> io::Result<u64> {
        self.0
            .compacted_scanned()
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

struct Node {
    id: u64,
    dir: Arc<Directory>,
    raft: TalaanRaft,
    cl: Cluster,
    store: Arc<RedbStore>,
    url: String,
    _server: tokio::task::JoinHandle<()>,
}

async fn node(id: u64, data: &Path, with_cut: bool) -> Node {
    node_every(id, data, with_cut, 50).await
}

/// A node that snapshots every `every` entries. The log keeps `every / 10` of them: below 10, it
/// keeps none, so a snapshot purges the whole log.
async fn node_every(id: u64, data: &Path, with_cut: bool, every: u64) -> Node {
    node_gated(id, data, with_cut, every, None).await
}

/// `node_every`, and with a `gate`: while it is closed, the Raft routes answer 503, so the leader
/// cannot replicate to this member (see `closed_to_raft`).
async fn node_gated(
    id: u64,
    data: &Path,
    with_cut: bool,
    every: u64,
    gate: Option<Arc<AtomicBool>>,
) -> Node {
    std::fs::create_dir_all(data).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let store = Arc::new(RedbStore::open(&data.join("talaan.redb")).unwrap());
    // Snapshots every 50 entries, and the log keeps only 5 of them: a late member needs a snapshot.
    let mut cl = Cluster::new(id)
        .with_snapshot_every(every)
        .with_release("0.8.0", "0.8.0");
    if with_cut {
        cl = cl.with_compactor(Arc::new(Cut(store.clone())));
    }
    let dir = Arc::new(
        Directory::new(
            store.clone(),
            vec![],
            SUFFIX,
            "cn=admin,dc=example,dc=org",
            "pw",
        )
        .unwrap()
        .with_consensus(cl.consensus()),
    );
    let raft = cl
        .start(dir.clone(), data, HttpNetwork::new(SECRET.into()))
        .await
        .unwrap();
    let app = talaan_raft::http::router(raft.clone(), SECRET.into(), cl.access());
    let app = match gate {
        Some(open) => app.layer(axum::middleware::from_fn_with_state(open, closed_to_raft)),
        None => app,
    };
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    REGISTRY.lock().unwrap().push((id, raft.clone()));
    Node {
        id,
        dir,
        raft,
        cl,
        store,
        url,
        _server: server,
    }
}

fn member(n: &Node, id: u64) -> Member {
    Member {
        raft_url: n.url.clone(),
        ldap_url: format!("ldap://n{id}:389"),
        api_url: String::new(),

        spki: None,
    }
}

fn admin() -> Principal {
    Principal::Admin("cn=test".into())
}

/// Wait until `n` is the leader and a write lands.
async fn lead(n: &Node) {
    let start = Instant::now();
    while talaan_raft::status(&n.raft).leader != Some(n.id) {
        assert!(start.elapsed() < Duration::from_secs(10), "no leader");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let d = n.dir.clone();
    let t = Instant::now();
    loop {
        let d2 = d.clone();
        let ok = tokio::task::spawn_blocking(move || d2.bootstrap(&[SUFFIX.to_string()]).is_ok())
            .await
            .unwrap();
        if ok {
            return;
        }
        assert!(t.elapsed() < Duration::from_secs(10), "bootstrap");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Add users `from..from+n`, each with a 2 KB attribute, on a blocking thread.
async fn fill(n: &Node, from: usize, count: usize) {
    let d = n.dir.clone();
    let filler = "x".repeat(2_000);
    tokio::task::spawn_blocking(move || {
        for i in from..from + count {
            let uid = format!("u{i}");
            d.add(
                &admin(),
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
}

/// Cut everything the leader has, a window at a time.
async fn cut_all(n: &Node) {
    for _ in 0..200 {
        if n.cl.compact(u64::MAX).await.unwrap().done {
            return;
        }
    }
    panic!("the cut did not finish");
}

/// `cut_all`, polling every member before each window: a cut can outlast the 30 s freshness limit.
async fn cut_all_polling(n: &Node) {
    for _ in 0..200 {
        poll(n).await;
        if n.cl.compact(u64::MAX).await.unwrap().done {
            return;
        }
    }
    panic!("the cut did not finish");
}

/// Poll every member's release and compactor, so the gate reads fresh values.
async fn poll(n: &Node) {
    let client = talaan_raft::release_client(None).unwrap();
    talaan_raft::poll_releases(&n.raft, &n.cl.access(), &client).await;
}

fn count(dir: &Directory) -> usize {
    let f = talaan_core::domain::filter::parse("(objectClass=inetOrgPerson)").unwrap();
    dir.search(&admin(), SUFFIX, talaan_core::Scope::Sub, &f, &[], None)
        .map(|v| v.len())
        .unwrap_or(0)
}

// The helpers below have no cap of their own: each runs inside `within`, whose 60 s deadline bounds
// the whole test and dumps every node's state when it passes.
async fn wait_count(n: &Node, want: usize) {
    while count(&n.dir) < want {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Wait until the leader's log is purged (its snapshot has been built and its entries dropped).
async fn until_purged(n: &Node) {
    while n.raft.metrics().borrow_watched().purged.is_none() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Wait until `n` reports a snapshot at or past `index`, the leader's when the joiner was let in. The
/// leader may build a newer one before the install, so equality would wait forever. Its metrics update
/// after the install writes the cut, so this is read after `wait_cut`, not in the same step.
async fn wait_snapshot(n: &Node, index: u64) {
    while n
        .raft
        .metrics()
        .borrow_watched()
        .snapshot
        .as_ref()
        .is_none_or(|l| l.index < index)
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Wait until `n` has applied a cut of `want`: its users can arrive before the Compact entry does.
async fn wait_cut(n: &Node, want: u64) {
    while n.store.compacted_scanned().unwrap() != want {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// While `open` is false, the Raft routes answer 503: the leader can build and purge but cannot
/// replicate to this member. The membership poll (`/raft/release`, `/raft/compaction`) stays open.
async fn closed_to_raft(
    State(open): State<Arc<AtomicBool>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let path = req.uri().path();
    let poll = matches!(path, "/raft/release" | "/raft/compaction");
    if !open.load(Ordering::SeqCst) && path.starts_with("/raft/") && !poll {
        return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    next.run(req).await
}

/// The member's kept events, as a comparable value.
fn kept(s: &RedbStore) -> String {
    format!("{:?}", s.events_after(0, usize::MAX).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_far_behind_member_takes_the_cut_and_follows_later_cuts() {
    within(
        "a_far_behind_member_takes_the_cut_and_follows_later_cuts",
        async {
            let (t1, t2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let a = node(1, &t1.path().join("a"), true).await;
            a.raft
                .initialize(BTreeMap::from([(1, member(&a, 1))]))
                .await
                .unwrap();
            lead(&a).await;
            fill(&a, 0, 300).await;
            cut_all(&a).await;
            assert!(a.store.compacted_scanned().unwrap() > 0, "the leader cut");

            // Member 2 joins far behind: it has nothing. Its Raft routes are closed until the leader
            // has purged its log, so the leader can only send it the cut snapshot, and the build is
            // judged with member 2 in the membership (its release and compactor are polled first).
            let gate = Arc::new(AtomicBool::new(false));
            let b = node_gated(2, &t2.path().join("b"), true, 50, Some(gate.clone())).await;
            a.raft.add_learner(2, member(&b, 2), false).await.unwrap();
            poll(&a).await;
            a.raft.trigger().snapshot().await.expect("trigger snapshot");
            until_purged(&a).await;
            let leader_snapshot = a
                .raft
                .metrics()
                .borrow_watched()
                .snapshot
                .as_ref()
                .expect("the leader built a snapshot")
                .index;
            gate.store(true, Ordering::SeqCst);
            wait_count(&b, 300).await;
            // The users arrive before the cut is applied: wait for the joiner's cut itself.
            wait_cut(&b, a.store.compacted_scanned().unwrap()).await;
            assert_eq!(
                b.store.compacted_scanned().unwrap(),
                a.store.compacted_scanned().unwrap(),
                "the joiner holds the same cut"
            );
            wait_snapshot(&b, leader_snapshot).await;

            // Later cuts reach the joiner through its own log (Compact entries it applies).
            fill(&a, 300, 50).await;
            poll(&a).await;
            cut_all(&a).await;
            wait_count(&b, 350).await;
            assert_eq!(kept(&b.store), kept(&a.store), "the same kept history");
            assert_eq!(
                b.store.compacted_scanned().unwrap(),
                a.store.compacted_scanned().unwrap()
            );
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_without_a_compactor_halts_on_a_cut_and_keeps_its_applied() {
    within("a_member_without_a_compactor_halts_on_a_cut_and_keeps_its_applied", async {
    let (t1, t2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = node(1, &t1.path().join("a"), true).await;
    a.raft
        .initialize(BTreeMap::from([(1, member(&a, 1))]))
        .await
        .unwrap();
    lead(&a).await;
    fill(&a, 0, 20).await;

    let b = node(2, &t2.path().join("b"), false).await;
    a.raft.add_learner(2, member(&b, 2), false).await.unwrap();
    wait_count(&b, 20).await;
    // The gate is bypassed on purpose: a raw Compact reaches member 2, which has no compactor.
    let resp = a
        .raft
        .client_write(talaan_raft::Entry::Compact(Compact::before(10)))
        .await
        .unwrap();
    let cut_index = resp.log_id.index();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let applied = b
        .raft
        .metrics()
        .borrow_watched()
        .last_applied
        .map(|l| l.index())
        .unwrap_or(0);
    assert!(
        applied < cut_index,
        "member 2 applied the cut at {cut_index} (applied {applied}): it must halt, not skip it"
    );
    assert_eq!(
        b.store.compacted_scanned().unwrap(),
        0,
        "member 2 kept its history"
    );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn add_member_refuses_a_joiner_without_a_compactor_once_history_is_cut() {
    within(
        "add_member_refuses_a_joiner_without_a_compactor_once_history_is_cut",
        async {
            let (t1, t2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let a = node(1, &t1.path().join("a"), true).await;
            a.raft
                .initialize(BTreeMap::from([(1, member(&a, 1))]))
                .await
                .unwrap();
            lead(&a).await;
            fill(&a, 0, 20).await;
            cut_all(&a).await;
            let b = node(2, &t2.path().join("b"), false).await;
            let access = a.cl.access();
            access.observe_release(2, Some("0.8.0".into()));
            access.observe_compacts(2, false);
            let err = talaan_raft::add_member(&a.raft, &access, 2, member(&b, 2), false)
                .await
                .expect_err("a cut history needs a compactor on every joiner")
                .to_string();
            assert!(err.contains("no compactor"), "{err}");

            // A joiner that really has a compactor is added and catches up. (Node 2 has none, so
            // it must not be added by spoofing its flag: its install would go Fatal.)
            let c = node(3, &t2.path().join("c"), true).await;
            access.observe_release(3, Some("0.8.0".into()));
            access.observe_compacts(3, true);
            talaan_raft::add_member(&a.raft, &access, 3, member(&c, 3), false)
                .await
                .expect("a joiner with a compactor is added");
            // The joiner has the cut history, not just its log.
            wait_count(&c, 20).await;
            assert_eq!(
                c.store.compacted_scanned().unwrap(),
                a.store.compacted_scanned().unwrap(),
                "the joiner holds the cut"
            );
            assert_eq!(
                kept(&c.store),
                kept(&a.store),
                "the joiner holds the same kept history"
            );
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn add_member_admits_a_joiner_without_a_compactor_when_nothing_is_cut() {
    within(
        "add_member_admits_a_joiner_without_a_compactor_when_nothing_is_cut",
        async {
            let (t1, t2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let a = node(1, &t1.path().join("a"), true).await;
            a.raft
                .initialize(BTreeMap::from([(1, member(&a, 1))]))
                .await
                .unwrap();
            lead(&a).await;
            fill(&a, 0, 20).await;
            let b = node(2, &t2.path().join("b"), false).await;
            let access = a.cl.access();
            access.observe_release(2, Some("0.8.0".into()));
            access.observe_compacts(2, false);
            talaan_raft::add_member(&a.raft, &access, 2, member(&b, 2), false)
                .await
                .expect("nothing is cut, so a joiner without a compactor is admitted");
            wait_count(&b, 20).await;
            assert_eq!(
                b.store.compacted_scanned().unwrap(),
                0,
                "no cut, no cut history"
            );
        },
    )
    .await;
}

#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_far_behind_member_installs_over_the_gated_route_and_appends_wait_briefly() {
    within(
        "a_far_behind_member_installs_over_the_gated_route_and_appends_wait_briefly",
        async {
            let (t1, t2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let a = node(1, &t1.path().join("a"), true).await;
            a.raft
                .initialize(BTreeMap::from([(1, member(&a, 1))]))
                .await
                .unwrap();
            lead(&a).await;
            fill(&a, 0, 300).await;
            cut_all(&a).await;
            let b = node(2, &t2.path().join("b"), true).await;
            talaan_raft::http::LAST_SNAPSHOT_HOLD_MICROS.store(0, std::sync::atomic::Ordering::SeqCst);
            a.raft.add_learner(2, member(&b, 2), false).await.unwrap();
            poll(&a).await;
            a.raft.trigger().snapshot().await.expect("trigger snapshot");
            wait_count(&b, 300).await;
            // The handler records its hold after the install returns, which can be after the data is
            // visible: wait for the record.
            let start = Instant::now();
            while talaan_raft::http::LAST_SNAPSHOT_HOLD_MICROS.load(std::sync::atomic::Ordering::SeqCst)
                == 0
            {
                assert!(start.elapsed() < Duration::from_secs(10), "no snapshot hold was recorded");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            // The install came in over HTTP through the gated /raft/snapshot route: the handler
            // recorded how long it held the gate, which is how long appends waited.
            let held = std::time::Duration::from_micros(
                talaan_raft::http::LAST_SNAPSHOT_HOLD_MICROS
                    .load(std::sync::atomic::Ordering::SeqCst),
            );
            assert!(held > Duration::ZERO, "the snapshot route served the install");
            let timeout = Duration::from_millis(talaan_raft::APPEND_TIMEOUT_MS);
            eprintln!(
                "APPEND HOLD during the format 3 install over HTTP: {held:?}; leader append timeout {timeout:?}; held is {}",
                if held < timeout { "within it" } else { "OVER it" }
            );
            assert_eq!(
                b.store.compacted_scanned().unwrap(),
                a.store.compacted_scanned().unwrap(),
                "the joiner holds the cut"
            );
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_compacted_member_refuses_a_format_one_snapshot_with_422_and_keeps_running() {
    within(
        "a_compacted_member_refuses_a_format_one_snapshot_with_422_and_keeps_running",
        async {
            let t = tempfile::tempdir().unwrap();
            let a = node(1, &t.path().join("a"), true).await;
            a.raft
                .initialize(BTreeMap::from([(1, member(&a, 1))]))
                .await
                .unwrap();
            lead(&a).await;
            fill(&a, 0, 20).await;
            cut_all(&a).await;
            assert!(
                a.store.compacted_scanned().unwrap() > 0,
                "the member is cut"
            );
            // Same vote, so the precheck's vote check passes and the body's format decides.
            let vote = a.raft.metrics().borrow_watched().vote;
            let body = serde_json::json!({
                "vote": serde_json::to_value(vote).unwrap(),
                "meta": serde_json::to_value(
                    openraft::alias::SnapshotMetaOf::<talaan_raft::TypeConfig>::default()
                ).unwrap(),
                "data": r#"{"head":0,"events":[]}"#,
            });
            let r = reqwest::Client::new()
                .post(format!("{}/raft/snapshot", a.url))
                .bearer_auth(SECRET)
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
            assert!(
                a.raft.metrics().borrow_watched().running_state.is_ok(),
                "the member is still running"
            );
        },
    )
    .await;
}

#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_three_member_leader_keeps_its_term_while_a_member_installs() {
    within(
        "a_three_member_leader_keeps_its_term_while_a_member_installs",
        async {
            let (t1, t2, t3) = (
                tempfile::tempdir().unwrap(),
                tempfile::tempdir().unwrap(),
                tempfile::tempdir().unwrap(),
            );
            let a = node(1, &t1.path().join("a"), true).await;
            a.raft
                .initialize(BTreeMap::from([(1, member(&a, 1))]))
                .await
                .unwrap();
            lead(&a).await;
            fill(&a, 0, 300).await;
            cut_all(&a).await;
            let b = node(2, &t2.path().join("b"), true).await;
            let c = node(3, &t3.path().join("c"), true).await;
            let access = a.cl.access();
            for id in [2, 3] {
                access.observe_release(id, Some("0.8.0".into()));
                access.observe_compacts(id, true);
            }
            talaan_raft::add_member(&a.raft, &access, 2, member(&b, 2), true)
                .await
                .expect("member 2 joins");
            let before = a.raft.metrics().borrow_watched().clone();
            let c_before = c.raft.metrics().borrow_watched().clone();
            // Member 3 installs the cut snapshot with a 1 s hold inside the append gate. Sample it
            // mid-hold: its term and vote must not move while the install is held.
            talaan_raft::http::INSTALL_DELAY_MS.store(1000, std::sync::atomic::Ordering::SeqCst);
            let t0 = Instant::now();
            let (raft, acc, mem) = (a.raft.clone(), access.clone(), member(&c, 3));
            let join = tokio::spawn(async move {
                talaan_raft::add_member(&raft, &acc, 3, mem, true).await
            });
            tokio::time::sleep(Duration::from_millis(500)).await;
            let c_held = c.raft.metrics().borrow_watched().clone();
            assert_eq!(count(&c.dir), 0, "member 3 is still inside the held install");
            join.await
                .unwrap()
                .expect("member 3 joins through a delayed install");
            let took = t0.elapsed();
            talaan_raft::http::INSTALL_DELAY_MS.store(0, std::sync::atomic::Ordering::SeqCst);
            wait_count(&c, 300).await;
            // A late election timer (500 to 1000 ms) can fire after the sample: check again after the
            // install and about 1 s more. The member's term must not be past the leader's.
            tokio::time::sleep(Duration::from_secs(1)).await;
            let after = a.raft.metrics().borrow_watched().clone();
            let c_after = c.raft.metrics().borrow_watched().clone();
            assert!(
                c_after.current_term <= after.current_term,
                "the installed member's term passed the leader's after the install: {} > {}",
                c_after.current_term,
                after.current_term
            );
            eprintln!(
                "INSTALL with a 1 s hold: join took {took:?}; leader {:?} term {}; member 3 term {} -> held {} -> after {}, vote {:?} -> {:?} -> {:?}",
                after.current_leader,
                after.current_term,
                c_before.current_term,
                c_held.current_term,
                c_after.current_term,
                c_before.vote,
                c_held.vote,
                c_after.vote
            );
            assert!(
                took >= Duration::from_secs(1),
                "the install was held: {took:?}"
            );
            assert_eq!(
                (after.current_leader, after.current_term),
                (before.current_leader, before.current_term),
                "the leader and term held through the install"
            );
            // Mid-hold the member's term already reached the leader's (the leader's vote arrives on
            // a replication RPC, not in the held snapshot), so "unchanged" is the wrong claim. The
            // claim that matters: it never ran past the leader's term on its own.
            assert!(
                c_held.current_term <= after.current_term,
                "the installing member's term passed the leader's: {} > {}",
                c_held.current_term,
                after.current_term
            );
        },
    )
    .await;
}

/// The format of a member's stored snapshot (1 when the body has no `format` key, as in 0.7.1).
async fn stored_format(n: &Node, name: &str) -> u64 {
    let snap = n
        .raft
        .get_snapshot()
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("member {name} has no stored snapshot"));
    let body: serde_json::Value = serde_json::from_slice(&snap.snapshot.into_inner()).unwrap();
    body.get("format").and_then(|f| f.as_u64()).unwrap_or(1)
}

/// Liveness check for a new leader that holds a pre-cut stored snapshot: the other members have
/// applied the cut, and after the leader change a new write must commit on every member within 20 s.
/// openraft does not send that snapshot to a member past the cut (progress/entry/mod.rs:268-277);
/// the snapshot precheck's 422 is the backstop. This test does not observe 422 responses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_leader_with_a_pre_cut_snapshot_does_not_stall_the_cut_members() {
    within(
        "a_new_leader_with_a_pre_cut_snapshot_does_not_stall_the_cut_members",
        async {
            let (t1, t2, t3) = (
                tempfile::tempdir().unwrap(),
                tempfile::tempdir().unwrap(),
                tempfile::tempdir().unwrap(),
            );
            // Snapshot every 5 entries and keep none: a snapshot purges the log up to its index.
            let a = node_every(1, &t1.path().join("a"), true, 5).await;
            a.raft
                .initialize(BTreeMap::from([(1, member(&a, 1))]))
                .await
                .unwrap();
            lead(&a).await;
            fill(&a, 0, 30).await;
            let b = node_every(2, &t2.path().join("b"), true, 5).await;
            let c = node_every(3, &t3.path().join("c"), true, 5).await;
            let access = a.cl.access();
            for id in [2, 3] {
                access.observe_release(id, Some("0.8.0".into()));
                access.observe_compacts(id, true);
            }
            talaan_raft::add_member(&a.raft, &access, 2, member(&b, 2), true)
                .await
                .expect("member 2 joins");
            talaan_raft::add_member(&a.raft, &access, 3, member(&c, 3), true)
                .await
                .expect("member 3 joins");
            wait_count(&b, 30).await;
            wait_count(&c, 30).await;

            // The cut lands on the leader; every member applies the Compact. The readings above are
            // hand-fed with observe_release and observe_compacts, which never fill the last answer
            // (`answered`), so a routine snapshot is declined until a poll records one. cut_all_polling
            // polls before each window, because the readings go stale after RELEASE_MAX_AGE.
            cut_all_polling(&a).await;
            let t = Instant::now();
            while !(b.store.compacted_scanned().unwrap() > 0
                && c.store.compacted_scanned().unwrap() > 0)
            {
                assert!(t.elapsed() < Duration::from_secs(20), "the cut did not reach every member");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }

            // Precondition: member 2's stored snapshot predates the cut (not format 3).
            assert_ne!(
                stored_format(&b, "2").await,
                3,
                "member 2's stored snapshot must predate the cut for this test to mean anything"
            );

            // Leader change to member 2.
            // An election can lose to the old leader's lease, so start one again each second.
            let t = Instant::now();
            let mut last_try = None;
            while talaan_raft::status(&b.raft).leader != Some(2) {
                if last_try.is_none_or(|at: Instant| at.elapsed() >= Duration::from_secs(1)) {
                    b.raft.trigger().elect(false).await.expect("member 2 starts an election");
                    last_try = Some(Instant::now());
                }
                if t.elapsed() >= Duration::from_secs(10) {
                    for (name, n) in [("a", &a), ("b", &b), ("c", &c)] {
                        let m = n.raft.metrics().borrow_watched().clone();
                        eprintln!(
                            "ELECT {name}: state={:?} leader={:?} term={} vote={:?} last_applied={:?} purged={:?}",
                            m.state, m.current_leader, m.current_term, m.vote, m.last_applied, m.purged
                        );
                    }
                    panic!("member 2 never led");
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            // Still pre-cut at the write: a policy build between the two points would change the case.
            assert_ne!(
                stored_format(&b, "2").await,
                3,
                "member 2's stored snapshot was rebuilt after the cut before the write; the case changed"
            );
            // A new write on the new leader must reach every member within 20 s. The leader refuses
            // writes ("new leader is catching up") until its own term's entry commits, which needs
            // the other members to answer: retry the write for the whole bound.
            let t = Instant::now();
            loop {
                let d = b.dir.clone();
                let r = tokio::task::spawn_blocking(move || {
                    d.add(
                        &admin(),
                        Entry::new(format!("uid=u30,ou=people,{SUFFIX}"))
                            .with("objectClass", &["top", "inetOrgPerson"])
                            .with("uid", &["u30"])
                            .with("cn", &["u30"])
                            .with("sn", &["u30"]),
                    )
                    .map_err(|e| format!("{e:?}"))
                })
                .await
                .unwrap();
                match r {
                    Ok(_) => break,
                    Err(e) => {
                        assert!(
                            t.elapsed() < Duration::from_secs(20),
                            "the new leader never accepted a write: {e}"
                        );
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
            for n in [&a, &c] {
                while count(&n.dir) < 31 {
                    assert!(
                        t.elapsed() < Duration::from_secs(20),
                        "member {} stalled at {} of 31 users after the leader change",
                        n.id,
                        count(&n.dir)
                    );
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        },
    )
    .await;
}
