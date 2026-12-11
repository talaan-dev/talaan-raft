//! An existing server's data becomes a cluster, history intact.

use openraft::rt::WatchReceiver;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use talaan_core::{
    AsOf, Directory, DirectoryEvent, Entry, EntryStore, Filter, Modification, Principal, Scope,
};
use talaan_raft::{Cluster, Member, local::LocalNetwork};

const SUFFIX: &str = "dc=example,dc=org";

fn member(id: u64) -> Member {
    Member {
        raft_url: format!("local://{id}"),
        ldap_url: format!("ldap://n{id}:389"),
        api_url: format!("http://n{id}:8080"),

        spki: None,
    }
}

fn admin() -> Principal {
    Principal::Admin("cn=test".into())
}

fn log(store: &dyn EntryStore) -> Vec<DirectoryEvent> {
    store.events_after(0, usize::MAX).unwrap()
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A single server with some history: adds, a change, a rename, a delete.
fn old_server(path: &Path) -> Arc<dyn EntryStore> {
    let store: Arc<dyn EntryStore> =
        Arc::new(talaan_store_redb::RedbStore::open(&path.join("old.redb")).unwrap());
    let d = Directory::new(
        store.clone(),
        vec![],
        SUFFIX,
        "cn=admin,dc=example,dc=org",
        "pw",
    )
    .unwrap();
    d.bootstrap(&[SUFFIX.to_string()]).unwrap();
    for uid in ["alice", "bob", "carol"] {
        d.add(
            &admin(),
            Entry::new(format!("uid={uid},ou=people,{SUFFIX}"))
                .with("objectClass", &["top", "inetOrgPerson"])
                .with("uid", &[uid])
                .with("cn", &[uid])
                .with("sn", &[uid]),
        )
        .unwrap();
    }
    d.modify(
        &admin(),
        &format!("uid=alice,ou=people,{SUFFIX}"),
        &[Modification::Replace("title".into(), vec!["Lead".into()])],
    )
    .unwrap();
    d.rename(
        &admin(),
        &format!("uid=bob,ou=people,{SUFFIX}"),
        "uid=robert",
        true,
        None,
    )
    .unwrap();
    d.delete(&admin(), &format!("uid=carol,ou=people,{SUFFIX}"))
        .unwrap();
    store
}

async fn boot(id: u64, data: &Path, net: &LocalNetwork) -> (Arc<Directory>, Cluster) {
    let store = talaan_store_redb::RedbStore::open(&data.join("talaan.redb")).unwrap();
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
    let raft = cluster.start(dir.clone(), data, net.clone()).await.unwrap();
    net.add(id, raft);
    (dir, cluster)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seed_keeps_history_and_members_copy_it() {
    let old_dir = tempfile::tempdir().unwrap();
    let source = old_server(old_dir.path());
    let want = log(source.as_ref());
    assert!(want.len() >= 9);

    let tmp: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let net = LocalNetwork::default();
    let (d1, c1) = boot(1, tmp[0].path(), &net).await;
    let (d2, c2) = boot(2, tmp[1].path(), &net).await;
    let (d3, _c3) = boot(3, tmp[2].path(), &net).await;

    let n = talaan_raft::seed(&c1, member(1), source.as_ref())
        .await
        .unwrap();
    assert_eq!(n, want.len() as u64);
    assert_eq!(
        log(d1.store()),
        want,
        "same changes, numbers, times and actors"
    );
    assert_eq!(
        talaan_raft::seed(&c1, member(1), source.as_ref())
            .await
            .unwrap(),
        0,
        "running it again does nothing"
    );

    // Members join afterwards and copy everything (from a snapshot: the log was purged).
    let raft = c1.raft().unwrap();
    c1.access().observe_release(2, Some("0.7.0".into()));
    talaan_raft::add_member(raft, &c1.access(), 2, member(2), true)
        .await
        .unwrap();
    c1.access().observe_release(3, Some("0.7.0".into()));
    talaan_raft::add_member(raft, &c1.access(), 3, member(3), true)
        .await
        .unwrap();
    for d in [&d2, &d3] {
        until("members to copy the seeded data", || log(d.store()) == want).await;
    }
    assert_eq!(talaan_raft::status(raft).voters, vec![1, 2, 3]);

    // Time travel answers the same as on the old server.
    let alice = format!("uid=alice,ou=people,{SUFFIX}");
    let all = Filter::Present("objectclass".into());
    let before_title = want.iter().find(|e| e.dn == alice).unwrap().seq; // alice's creation
    let then = d3
        .search(
            &admin(),
            &alice,
            Scope::Base,
            &all,
            &[],
            Some(AsOf::Seq(before_title)),
        )
        .unwrap();
    assert!(then[0].get("title").is_none());
    let now = d3
        .search(&admin(), &alice, Scope::Base, &all, &[], None)
        .unwrap();
    assert!(now[0].has_value("title", "Lead"));

    // The cluster carries on from the old head.
    let d = d1.clone();
    let ev = tokio::task::spawn_blocking(move || {
        d.add(
            &admin(),
            Entry::new(format!("uid=dave,ou=people,{SUFFIX}"))
                .with("objectClass", &["top", "inetOrgPerson"])
                .with("uid", &["dave"])
                .with("cn", &["dave"])
                .with("sn", &["dave"]),
        )
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(ev.seq, want.len() as u64 + 1);

    // Refused: seeding a cluster that already has other voters.
    let err = talaan_raft::seed(&c2, member(2), source.as_ref())
        .await
        .unwrap_err();
    assert!(err.contains("just this member"), "{err}");
    let _ = c2.raft().unwrap().metrics().borrow_watched().id;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seed_refuses_a_cluster_with_other_data() {
    let old_dir = tempfile::tempdir().unwrap();
    let source = old_server(old_dir.path());
    let other_dir = tempfile::tempdir().unwrap();
    let other = old_server(other_dir.path()); // same shape, different entryUUIDs and times

    let tmp = tempfile::tempdir().unwrap();
    let net = LocalNetwork::default();
    let (_d, c) = boot(1, tmp.path(), &net).await;
    talaan_raft::seed(&c, member(1), other.as_ref())
        .await
        .unwrap();
    let err = talaan_raft::seed(&c, member(1), source.as_ref())
        .await
        .unwrap_err();
    assert!(err.contains("not the source"), "{err}");
}
