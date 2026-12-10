//! The HTTP add-member route refuses a `local://` raft URL before anything is sent to it.

use std::sync::Arc;
use talaan_core::Directory;
use talaan_raft::{Cluster, local::LocalNetwork};

const SECRET: &str = "s3cret-add-member-route";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_http_add_route_refuses_a_local_raft_url() {
    let tmp = tempfile::tempdir().unwrap();
    let store = talaan_store_redb::RedbStore::open(&tmp.path().join("talaan.redb")).unwrap();
    let cluster = Cluster::new(1);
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
    let raft = cluster
        .start(dir, tmp.path(), LocalNetwork::default())
        .await
        .unwrap();
    let app = talaan_raft::http::router(raft, SECRET.into(), cluster.access());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let body = serde_json::json!({
        "id": 2,
        "member": {
            "raft_url": "local://2",
            "ldap_url": "ldap://n2:389",
            "api_url": "http://n2:8080"
        }
    });
    let r = reqwest::Client::new()
        .post(format!("{base}/raft/members"))
        .bearer_auth(SECRET)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    let text = r.text().await.unwrap();
    assert!(
        text.contains("local://"),
        "the refusal names the scheme: {text}"
    );
}
