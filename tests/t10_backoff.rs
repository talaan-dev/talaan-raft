//! T10 (measurement only, no behaviour change): what the openraft leader does when a follower's
//! Raft route answers 403. Member 1 leads, member 2 is real, member 3 is a stub that answers every
//! Raft POST with 403 and records when each request arrived. Run with --ignored --nocapture.

use axum::{Router, extract::Request, http::StatusCode, response::Response, routing::any};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use talaan_core::{Directory, Entry, Principal};
use talaan_raft::{Cluster, Member, http::HttpNetwork};

const SUFFIX: &str = "dc=example,dc=org";
const SECRET: &str = "t10-measurement-secret";

async fn listen(app: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://{addr}")
}

async fn real(
    id: u64,
    tmp: &tempfile::TempDir,
) -> (Arc<Directory>, talaan_raft::TalaanRaft, Cluster) {
    let store = talaan_store_redb::RedbStore::open(&tmp.path().join("talaan.redb")).unwrap();
    let cl = Cluster::new(id);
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
    (dir, raft, cl)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "T10 measurement; run explicitly"]
async fn leader_retry_after_403() {
    let t1 = tempfile::tempdir().unwrap();
    let t2 = tempfile::tempdir().unwrap();
    let (d1, r1, c1) = real(1, &t1).await;
    let (_d2, r2, c2) = real(2, &t2).await;
    let access1 = c1.access();
    let a1 = listen(
        talaan_raft::http::router(r1.clone(), SECRET.into(), access1.clone()).merge(
            talaan_raft::forward::router(d1.clone(), SECRET.into(), access1),
        ),
    )
    .await;
    let a2 = listen(talaan_raft::http::router(
        r2.clone(),
        SECRET.into(),
        c2.access(),
    ))
    .await;

    // Stub member 3: every Raft POST is recorded with its time and answered 403.
    let log: Arc<Mutex<Vec<(Instant, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let l2 = log.clone();
    let stub = Router::new().fallback(any(move |req: Request| {
        let l2 = l2.clone();
        async move {
            l2.lock()
                .unwrap()
                .push((Instant::now(), req.uri().path().to_string()));
            Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(axum::body::Body::from("t10 stub"))
                .unwrap()
        }
    }));
    let a3 = listen(stub).await;

    let member = |url: &str| Member {
        raft_url: url.into(),
        ldap_url: "ldap://x:389".into(),
        api_url: "http://x:8080".into(),

        spki: None,
    };
    let all: BTreeMap<u64, Member> = [(1, member(&a1)), (2, member(&a2)), (3, member(&a3))]
        .into_iter()
        .collect();
    c1.form(all).await.unwrap();

    let start = Instant::now();
    let admin = Principal::Admin("cn=test".into());
    let mut n = 0;
    while start.elapsed() < Duration::from_secs(15) {
        let dir = d1.clone();
        let admin = admin.clone();
        let uid = format!("u{n}");
        let e = Entry::new(format!("uid={uid},ou=people,{SUFFIX}"))
            .with("objectClass", &["top", "inetOrgPerson"])
            .with("uid", &[uid.as_str()])
            .with("cn", &[uid.as_str()])
            .with("sn", &[uid.as_str()]);
        let _ = tokio::task::spawn_blocking(move || dir.add(&admin, e)).await;
        n += 1;
        tokio::time::sleep(Duration::from_millis(700)).await;
    }
    let m = r1.metrics();
    let leader = openraft::rt::WatchReceiver::borrow_watched(&m).current_leader;
    let hits = log.lock().unwrap().clone();
    eprintln!(
        "T10 leader={leader:?} writes={n} stub_requests={}",
        hits.len()
    );
    let mut prev: Option<Instant> = None;
    for (i, (t, path)) in hits.iter().enumerate() {
        let gap = prev.map(|p| t.duration_since(p).as_millis()).unwrap_or(0);
        eprintln!(
            "T10 req {i:3} t+{:6}ms gap {gap:6}ms {path}",
            t.duration_since(start).as_millis()
        );
        prev = Some(*t);
    }
    drop(r2);
}
