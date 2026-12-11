//! Body limits and the order of checks on the Raft and forward routes: a caller without the
//! cluster secret is refused from the headers alone, before any body byte is read (so it can't
//! make a member buffer a large body), and each route has its own size limit.

use std::sync::Arc;
use std::time::Duration;
use talaan_core::Directory;
use talaan_raft::{Cluster, http::HttpNetwork};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SUFFIX: &str = "dc=example,dc=org";
const SECRET: &str = "s3cret-limits-test";

async fn serve(app: axum::Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    addr
}

async fn member(
    tmp: &tempfile::TempDir,
) -> (
    Arc<Directory>,
    talaan_raft::TalaanRaft,
    Arc<talaan_raft::Access>,
) {
    let store = talaan_store_redb::RedbStore::open(&tmp.path().join("talaan.redb")).unwrap();
    let cl = Cluster::new(1);
    let dir = Arc::new(
        Directory::new(
            Arc::new(store),
            vec![],
            SUFFIX,
            "cn=admin,dc=example,dc=org",
            "pw",
        )
        .unwrap()
        .with_consensus(cl.consensus()),
    );
    let raft = cl
        .start(dir.clone(), tmp.path(), HttpNetwork::new(SECRET.into()))
        .await
        .unwrap();
    let access = cl.access();
    std::mem::forget(cl);
    (dir, raft, access)
}

/// Sends only the request head, announcing a body of `len` bytes that never comes, and returns
/// the status line the server answers with (within 2 s).
async fn head_only(addr: &str, path: &str, auth: Option<&str>, len: usize) -> Option<String> {
    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    let auth = auth
        .map(|s| format!("authorization: Bearer {s}\r\n"))
        .unwrap_or_default();
    c.write_all(
        format!("POST {path} HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\n{auth}content-length: {len}\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = [0u8; 256];
    match tokio::time::timeout(Duration::from_secs(2), c.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => String::from_utf8_lossy(&buf[..n])
            .lines()
            .next()
            .map(str::to_string),
        _ => None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_secret_is_refused_before_the_body_is_read() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = member(&tmp).await;
    let addr = serve(
        talaan_raft::http::router(raft, SECRET.into(), access.clone())
            .merge(talaan_raft::forward::router(dir, SECRET.into(), access)),
    )
    .await;
    for path in [
        "/raft/snapshot",
        "/raft/append",
        "/raft/vote",
        "/raft/forward",
    ] {
        for auth in [None, Some("wrong-secret")] {
            let line = head_only(&addr, path, auth, 50 * 1024 * 1024).await;
            assert!(
                line.as_deref().is_some_and(|l| l.contains(" 401 ")),
                "{path} {auth:?}: answered {line:?} without waiting for the 50 MB body"
            );
        }
    }
    // With the secret, the server waits for the body instead (it is not refused early).
    assert_eq!(
        head_only(&addr, "/raft/snapshot", Some(SECRET), 1024).await,
        None
    );
}

/// Whether an oversize send was refused. The member may answer 413 and close while the client is
/// still sending the body; then the send fails with a reset or broken pipe, which is the same
/// refusal. A connect failure is not a refusal.
fn refused(r: Result<reqwest::Response, reqwest::Error>) -> bool {
    match r {
        Ok(resp) => resp.status() == reqwest::StatusCode::PAYLOAD_TOO_LARGE,
        Err(e) => e.is_request() && !e.is_connect(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_route_has_its_own_size_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, raft, access) = member(&tmp).await;
    let addr = serve(
        talaan_raft::http::router_with_body_limit(
            raft,
            SECRET.into(),
            2 * 1024 * 1024,
            access.clone(),
        )
        .merge(talaan_raft::forward::router(dir, SECRET.into(), access)),
    )
    .await;
    let post = |path: &str, n: usize| {
        reqwest::Client::new()
            .post(format!("http://{addr}{path}"))
            .bearer_auth(SECRET)
            .header("content-type", "application/json")
            .body(vec![b' '; n])
            .send()
    };
    // Forwarded writes: 4 MiB.
    assert!(refused(post("/raft/forward", 5 * 1024 * 1024).await));
    assert_ne!(
        post("/raft/forward", 1024).await.unwrap().status(),
        reqwest::StatusCode::PAYLOAD_TOO_LARGE
    );
    // Votes and membership: 1 MiB.
    assert!(refused(post("/raft/vote", 2 * 1024 * 1024).await));
    // Snapshots and AppendEntries: the configured limit (2 MiB here).
    assert!(refused(post("/raft/snapshot", 3 * 1024 * 1024).await));
    assert_ne!(
        post("/raft/snapshot", 1536 * 1024).await.unwrap().status(),
        reqwest::StatusCode::PAYLOAD_TOO_LARGE,
        "under the snapshot limit, though over the small one"
    );
}
