//! The HTTP membership routes refuse a `local://` raft URL before anything is sent to it.

use std::sync::Arc;
use talaan_core::Directory;
use talaan_raft::{Cluster, local::LocalNetwork};

const SECRET: &str = "s3cret-add-member-route";

/// A one-member cluster served over HTTP; returns the base URL. `certificate` serves the router in
/// certificate mode, which turns the https-only rule on for this member.
async fn serve(tmp: &std::path::Path, certificate: bool) -> String {
    let store = talaan_store_redb::RedbStore::open(&tmp.join("talaan.redb")).unwrap();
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
        .start(dir, tmp, LocalNetwork::default())
        .await
        .unwrap();
    let app = if certificate {
        talaan_raft::http::router_with_auth(
            raft,
            SECRET.into(),
            talaan_raft::http::DEFAULT_BODY_LIMIT,
            cluster.access(),
            talaan_raft::http::Auth::Certificate,
            talaan_raft::release_client(None).unwrap(),
        )
    } else {
        talaan_raft::http::router(raft, SECRET.into(), cluster.access())
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base
}

fn local_member() -> serde_json::Value {
    serde_json::json!({
        "raft_url": "local://2",
        "ldap_url": "ldap://n2:389",
        "api_url": "http://n2:8080"
    })
}

fn assert_refused(status: reqwest::StatusCode, text: &str) {
    assert_eq!(status, 400);
    assert!(
        text.contains("local://"),
        "the refusal names the scheme: {text}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_http_add_route_refuses_a_local_raft_url() {
    let tmp = tempfile::tempdir().unwrap();
    let base = serve(tmp.path(), false).await;
    let body = serde_json::json!({ "id": 2, "member": local_member() });
    let r = reqwest::Client::new()
        .post(format!("{base}/raft/members"))
        .bearer_auth(SECRET)
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = r.status();
    assert_refused(status, &r.text().await.unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_http_set_addresses_route_refuses_a_local_raft_url() {
    let tmp = tempfile::tempdir().unwrap();
    let base = serve(tmp.path(), false).await;
    let r = reqwest::Client::new()
        .put(format!("{base}/raft/members/1"))
        .bearer_auth(SECRET)
        .json(&local_member())
        .send()
        .await
        .unwrap();
    let status = r.status();
    assert_refused(status, &r.text().await.unwrap());
}

/// In certificate mode the URL check runs first and refuses `local://` as an invalid URL (422).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn certificate_mode_add_route_refuses_a_local_raft_url_with_422() {
    let tmp = tempfile::tempdir().unwrap();
    let base = serve(tmp.path(), true).await;
    let body = serde_json::json!({ "id": 2, "member": local_member() });
    let r = reqwest::Client::new()
        .post(format!("{base}/raft/members"))
        .bearer_auth(SECRET)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 422);
    assert!(r.text().await.unwrap().contains("not a valid URL"));
}
