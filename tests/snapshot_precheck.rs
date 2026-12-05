//! A snapshot that openraft would refuse by panicking (its last log id beyond the vote's leader, or
//! past the committed log id at the same index) is refused with 422 at the HTTP route, and the
//! member keeps running. A consistent snapshot still installs over the same route.

use openraft::Vote;
use openraft::alias::{LogIdOf, SnapshotMetaOf, VoteOf};
use openraft::rt::WatchReceiver;
use openraft::vote::RaftLeaderId;
use openraft::{LogId, impls::leader_id_std::LeaderId};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use talaan_core::Directory;
use talaan_raft::{Cluster, Member, TalaanRaft, TypeConfig, local::LocalNetwork};

const SECRET: &str = "s3cret-snapshot-precheck";
const SUFFIX: &str = "dc=example,dc=org";

/// The wire shape of `POST /raft/snapshot` (`SnapshotBody` in src/http.rs).
#[derive(Serialize)]
struct Body {
    vote: VoteOf<TypeConfig>,
    meta: SnapshotMetaOf<TypeConfig>,
    data: String,
}

fn member_entry(id: u64) -> Member {
    Member {
        raft_url: format!("local://{id}"),
        ldap_url: format!("ldap://n{id}:389"),
        api_url: format!("http://n{id}:8080"),
    }
}

fn log_id(term: u64, index: u64) -> LogIdOf<TypeConfig> {
    LogId::new(LeaderId::new(term, 1).to_committed(), index)
}

fn directory(cluster: &Cluster, tmp: &Path) -> Arc<Directory> {
    let store = talaan_store_redb::RedbStore::open(&tmp.join("talaan.redb")).unwrap();
    Arc::new(
        Directory::new(
            Arc::new(store),
            vec![],
            SUFFIX,
            "cn=admin,dc=example,dc=org",
            "pw",
        )
        .unwrap()
        .with_consensus(cluster.consensus()),
    )
}

/// Serve the member's Raft routes on a local port; returns the base URL.
async fn serve(raft: &TalaanRaft, cluster: &Cluster) -> String {
    let app = talaan_raft::http::router(raft.clone(), SECRET.to_string(), cluster.access());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn post(base: &str, body: &Body) -> (reqwest::StatusCode, String) {
    let resp = reqwest::Client::new()
        .post(format!("{base}/raft/snapshot"))
        .bearer_auth(SECRET)
        .json(body)
        .send()
        .await
        .unwrap();
    (resp.status(), resp.text().await.unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inconsistent_snapshots_are_refused_and_consistent_ones_install() {
    // Member 1 leads a one-member cluster and takes a snapshot.
    let tmp_a = tempfile::tempdir().unwrap();
    let cluster_a = Cluster::new(1).with_release("0.7.0", "0.7.0");
    let net = LocalNetwork::default();
    let raft_a = cluster_a
        .start(
            directory(&cluster_a, tmp_a.path()),
            tmp_a.path(),
            net.clone(),
        )
        .await
        .unwrap();
    net.add(1, raft_a.clone());
    cluster_a
        .form(BTreeMap::from([(1, member_entry(1))]))
        .await
        .unwrap();
    let start = Instant::now();
    while talaan_raft::status(&raft_a).leader != Some(1) {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "no leader elected"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    raft_a.trigger().snapshot().await.unwrap();
    let snap = loop {
        if let Some(s) = raft_a.get_snapshot().await.unwrap() {
            break s;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "no snapshot built"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let base_a = serve(&raft_a, &cluster_a).await;

    let (vote, committed) = {
        let m = raft_a.metrics().borrow_watched().clone();
        (m.vote, m.local_committed.unwrap())
    };
    let term = vote.leader_id().term();
    let index = committed.index();
    let data = String::from_utf8(snap.snapshot.into_inner()).unwrap();

    // (a) The snapshot's log id is in a later term than the vote's leader: beyond its leadership.
    let mut meta_a = snap.meta.clone();
    meta_a.last_log_id = Some(log_id(term + 1, index + 1));
    let (status, text) = post(
        &base_a,
        &Body {
            vote,
            meta: meta_a,
            data: data.clone(),
        },
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::UNPROCESSABLE_ENTITY, "{text}");
    assert!(text.contains("beyond the leadership"), "{text}");

    // (b) Later than the committed log id by term, but at the committed index: a different entry in
    // a committed slot. The vote is at term + 1, so only this check applies.
    let mut meta_b = snap.meta.clone();
    meta_b.last_log_id = Some(log_id(term + 1, index));
    let later_vote: VoteOf<TypeConfig> = Vote::new_committed(term + 1, 1);
    let (status, text) = post(
        &base_a,
        &Body {
            vote: later_vote,
            meta: meta_b,
            data: data.clone(),
        },
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::UNPROCESSABLE_ENTITY, "{text}");
    assert!(text.contains("not at a greater index"), "{text}");

    // The member survived both refusals with its state unchanged.
    {
        let m = raft_a.metrics().borrow_watched().clone();
        assert!(m.running_state.is_ok(), "{:?}", m.running_state);
        assert_eq!(m.vote, vote);
        assert_eq!(m.local_committed.as_ref(), Some(&committed));
    }

    // A consistent snapshot installs on a fresh member that has nothing committed.
    let tmp_b = tempfile::tempdir().unwrap();
    let cluster_b = Cluster::new(2).with_release("0.7.0", "0.7.0");
    let raft_b = cluster_b
        .start(
            directory(&cluster_b, tmp_b.path()),
            tmp_b.path(),
            LocalNetwork::default(),
        )
        .await
        .unwrap();
    let base_b = serve(&raft_b, &cluster_b).await;
    let last = snap.meta.last_log_id;
    let (status, text) = post(
        &base_b,
        &Body {
            vote,
            meta: snap.meta,
            data,
        },
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{text}");
    let installed = loop {
        let m = raft_b.metrics().borrow_watched().clone();
        if m.snapshot.is_some() {
            break m.snapshot;
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "snapshot not installed"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(installed, last);
}
