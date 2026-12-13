//! A cluster cuts its history in windows: one `Compact` entry per window, cut by the leader and
//! applied by every member. One member here, so the windows and their refusals are what is tested.

use openraft::rt::WatchReceiver;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use talaan_core::{Directory, Entry, EntryStore, Principal};
use talaan_raft::{Cluster, Compactor, Member, TalaanRaft, local::LocalNetwork};
use talaan_store_redb::RedbStore;

const SUFFIX: &str = "dc=example,dc=org";

/// The store as the compactor a caller wires in.
struct Cut(Arc<RedbStore>);

impl Compactor for Cut {
    fn compact(&self, before: u64) -> std::io::Result<u64> {
        self.0
            .compact(before)
            .map_err(|e| std::io::Error::other(e.to_string()))
    }
    fn compacted_scanned(&self) -> std::io::Result<u64> {
        self.0
            .compacted_scanned()
            .map_err(|e| std::io::Error::other(e.to_string()))
    }
}

fn admin() -> Principal {
    Principal::Admin("cn=test".into())
}

/// Start a one-member cluster on `data`; `with_cut` wires the compactor.
async fn start(
    data: &Path,
    with_cut: bool,
) -> (Arc<Directory>, Cluster, Arc<RedbStore>, TalaanRaft) {
    let store = Arc::new(RedbStore::open(&data.join("talaan.redb")).unwrap());
    let mut cluster = Cluster::new(1).with_release("0.8.0", "0.8.0");
    if with_cut {
        cluster = cluster.with_compactor(Arc::new(Cut(store.clone())));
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
        .with_consensus(cluster.consensus()),
    );
    let raft = cluster
        .start(dir.clone(), data, LocalNetwork::default())
        .await
        .unwrap();
    cluster
        .form(BTreeMap::from([(
            1,
            Member {
                raft_url: "local://1".into(),
                ldap_url: "ldap://n1:389".into(),
                api_url: String::new(),

                spki: None,
            },
        )]))
        .await
        .unwrap();
    // Writes run on blocking threads (the Directory waits for the leader); wait until one lands.
    let start = Instant::now();
    let d = dir.clone();
    loop {
        let ok = tokio::task::spawn_blocking({
            let d = d.clone();
            move || d.bootstrap(&[SUFFIX.to_string()]).is_ok()
        })
        .await
        .unwrap();
        if ok {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "no writable leader"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    (dir, cluster, store, raft)
}

/// Add `n` people (one event each through Raft), on a blocking thread.
async fn add_people(dir: &Arc<Directory>, from: usize, n: usize) {
    let d = dir.clone();
    tokio::task::spawn_blocking(move || {
        for i in from..from + n {
            d.add(
                &admin(),
                Entry::new(format!("uid=p{i},{SUFFIX}"))
                    .with("objectClass", &["top", "inetOrgPerson"])
                    .with("uid", &[format!("p{i}").as_str()])
                    .with("cn", &[format!("p{i}").as_str()])
                    .with("sn", &[format!("p{i}").as_str()]),
            )
            .unwrap();
        }
    })
    .await
    .unwrap();
}

/// What each seq from `from` on answers, as the store has it now.
fn answers(store: &RedbStore, from: u64) -> Vec<String> {
    (from..=store.head().unwrap())
        .map(|s| format!("{:?}", store.entries_at(s).unwrap()))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_without_a_compactor_refuses_to_cut() {
    let tmp = tempfile::tempdir().unwrap();
    let (_dir, cluster, _store, _raft) = start(tmp.path(), false).await;
    let e = cluster
        .compact(5)
        .await
        .expect_err("no compactor, no window");
    assert!(e.to_string().contains("no compactor"), "{e}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_window_cuts_and_later_times_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, cluster, store, _raft) = start(tmp.path(), true).await;
    add_people(&dir, 0, 30).await;
    let head = store.head().unwrap();
    let before = answers(&store, 15);

    let step = cluster.compact(15).await.unwrap();
    assert_eq!((step.scanned, step.done), (15, true));
    assert_eq!(store.compacted_scanned().unwrap(), 15);
    assert_eq!(
        answers(&store, 15),
        before,
        "every state from the cut on is unchanged"
    );
    assert!(
        store.entries_at(3).is_err(),
        "history below the cut is refused"
    );

    // A repeat, and an earlier cut, are done without another entry.
    assert_eq!(cluster.compact(15).await.unwrap().scanned, 15);
    assert_eq!(cluster.compact(7).await.unwrap().scanned, 15);
    assert_eq!(store.head().unwrap(), head);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn windows_chain_to_the_cut_past_one_window() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, cluster, store, _raft) = start(tmp.path(), true).await;
    add_people(&dir, 0, 1_050).await;
    let head = store.head().unwrap();
    let cut = head - 20;
    let before = answers(&store, cut);

    let first = cluster.compact(cut).await.unwrap();
    assert!(!first.done, "one window is at most COMPACT_WINDOW seqs");
    assert_eq!(first.scanned, talaan_raft::COMPACT_WINDOW);
    let second = cluster.compact(cut).await.unwrap();
    assert_eq!((second.scanned, second.done), (cut, true));
    assert_eq!(
        answers(&store, cut),
        before,
        "the chain leaves every state from the cut on"
    );
}

/// The index of the newest snapshot this member has built, if any.
fn snapshot_index(raft: &TalaanRaft) -> Option<u64> {
    let m = raft.metrics();
    let m = m.borrow_watched();
    m.snapshot.as_ref().map(|l| l.index())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_snapshots_once_when_it_reaches_the_cut() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, cluster, store, raft) = start(tmp.path(), true).await;
    add_people(&dir, 0, 1_050).await;
    let cut = store.head().unwrap() - 20;
    let before = snapshot_index(&raft);

    // A window short of the cut is not a snapshot: the run is still going.
    let first = cluster.compact(cut).await.unwrap();
    assert!(!first.done);
    // Bounded: any snapshot that appears in the window fails the test at once.
    let until = Instant::now() + Duration::from_millis(300);
    while Instant::now() < until {
        assert_eq!(snapshot_index(&raft), before, "no snapshot per window");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // The window that reaches the cut triggers the run's one snapshot.
    let second = cluster.compact(cut).await.unwrap();
    assert!(second.done);
    let target = {
        let m = raft.metrics();
        let m = m.borrow_watched();
        m.last_applied.as_ref().map_or(0, |l| l.index())
    };
    let began = Instant::now();
    loop {
        if snapshot_index(&raft).is_some_and(|i| i >= target) {
            break;
        }
        assert!(
            began.elapsed() < Duration::from_secs(20),
            "no snapshot covers the finished run"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retried_final_call_returns_with_the_cut_snapshot_in_place() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, cluster, store, raft) = start(tmp.path(), true).await;
    add_people(&dir, 0, 1_050).await;
    let cut = store.head().unwrap() - 20;
    let applied = || {
        let m = raft.metrics();
        let m = m.borrow_watched();
        m.last_applied.as_ref().map_or(0, |l| l.index())
    };

    let first = cluster.compact(cut).await.unwrap();
    assert!(!first.done);
    let second = cluster.compact(cut).await.unwrap();
    assert!(second.done);
    // A call that reports done has the cut's snapshot in place: no polling.
    assert!(snapshot_index(&raft).is_some_and(|i| i >= applied()));

    // A retry of the final call takes the early path and must still leave it in place.
    let retry = cluster.compact(cut).await.unwrap();
    assert_eq!((retry.scanned, retry.done), (cut, true));
    assert!(snapshot_index(&raft).is_some_and(|i| i >= applied()));
}
