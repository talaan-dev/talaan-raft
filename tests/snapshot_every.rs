//! `snapshot_every = 0` is refused at start: openraft would snapshot the whole event log at
//! every commit.

use std::sync::Arc;
use talaan_core::Directory;
use talaan_raft::{Cluster, local::LocalNetwork};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshot_every_zero_is_refused_at_start() {
    let tmp = tempfile::tempdir().unwrap();
    let store = talaan_store_redb::RedbStore::open(&tmp.path().join("talaan.redb")).unwrap();
    let cluster = Cluster::new(1).with_snapshot_every(0);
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
    let e = match cluster
        .start(dir, tmp.path(), LocalNetwork::default())
        .await
    {
        Ok(_) => panic!("snapshot_every = 0 must be refused"),
        Err(e) => e,
    };
    assert!(e.contains("snapshot_every = 0"), "{e}");
    assert!(
        !tmp.path().join("raft.redb").exists(),
        "refused before any Raft state is created"
    );
}
