//! A member's Raft state remembers its id: starting it under another id is refused.

use std::path::Path;
use std::sync::Arc;
use talaan_core::Directory;
use talaan_raft::{Cluster, local::LocalNetwork};

async fn start(id: u64, data: &Path) -> Result<talaan_raft::TalaanRaft, String> {
    // A stopped member's tasks let go of its store shortly after shutdown.
    let mut tries = 0;
    let store = loop {
        match talaan_store_redb::RedbStore::open(&data.join("talaan.redb")) {
            Ok(s) => break s,
            Err(e) if tries < 50 => {
                tries += 1;
                let _ = e;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            Err(e) => panic!("{e:?}"),
        }
    };
    let cluster = Cluster::new(id);
    let dir = Arc::new(
        Directory::new(
            Arc::new(store),
            vec![],
            "dc=example,dc=org",
            "cn=admin,dc=example,dc=org",
            "pw",
        )
        .unwrap()
        .with_consensus(cluster.consensus()),
    );
    cluster.start(dir, data, LocalNetwork::default()).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raft_state_keeps_its_member_id() {
    let tmp = tempfile::tempdir().unwrap();
    let raft = start(1, tmp.path()).await.unwrap();
    raft.shutdown().await.unwrap();
    drop(raft);

    let e = start(7, tmp.path()).await.unwrap_err();
    assert!(e.contains("belongs to member 1, not 7"), "{e}");

    let raft = start(1, tmp.path()).await.expect("its own id still starts");
    raft.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn is_new_until_the_member_takes_part() {
    let tmp = tempfile::tempdir().unwrap();
    assert!(Cluster::is_new(tmp.path()).unwrap(), "no raft.redb");

    // A start that never joins a cluster (e.g. it failed right after opening) is still new.
    let raft = start(1, tmp.path()).await.unwrap();
    raft.shutdown().await.unwrap();
    drop(raft);
    let start_ = std::time::Instant::now();
    let new = loop {
        match Cluster::is_new(tmp.path()) {
            Ok(n) => break n,
            Err(e) if start_.elapsed().as_secs() < 5 => {
                let _ = e;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            Err(e) => panic!("{e}"),
        }
    };
    assert!(new, "a created but unused raft.redb is new");

    // Formed (a vote and a log entry): no longer new.
    let raft = start(1, tmp.path()).await.unwrap();
    let me = talaan_raft::Member {
        raft_url: "local://1".into(),
        ldap_url: "ldap://n1:389".into(),
        api_url: "http://n1:8080".into(),

        spki: None,
    };
    raft.initialize(std::collections::BTreeMap::from([(1, me)]))
        .await
        .unwrap();
    raft.shutdown().await.unwrap();
    drop(raft);
    let start_ = std::time::Instant::now();
    let new = loop {
        match Cluster::is_new(tmp.path()) {
            Ok(n) => break n,
            Err(_) if start_.elapsed().as_secs() < 5 => {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await
            }
            Err(e) => panic!("{e}"),
        }
    };
    assert!(!new, "a member that formed a cluster is not new");
}
