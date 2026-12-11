//! `HttpForwarder` sends the cluster secret as `Authorization: Bearer` only when it has one. Two
//! members in one process; a write through the follower is forwarded to the leader, whose
//! `/raft/forward` route records the Authorization header it receives.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use talaan_core::{DirError, Directory, Entry, Principal};
use talaan_raft::{
    Cluster, Member, TalaanRaft, forward, forward::HttpForwarder, http, http::HttpNetwork,
};

const SUFFIX: &str = "dc=example,dc=org";
/// The cluster secret: the members' Raft traffic and inbound routes use it in every case.
const SECRET: &str = "s";
const T: Duration = Duration::from_secs(60);

/// Two members, each forwarding with `forwarder_secret`. Writes once through the follower and returns
/// that write's result and the Authorization value of each `/raft/forward` the leader received.
async fn write_through_follower(
    forwarder_secret: &str,
) -> (Result<(), DirError>, Vec<Option<String>>) {
    let forwarded = Arc::new(Mutex::new(Vec::new()));
    let tmp: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
    let mut listeners = Vec::new();
    let mut members = BTreeMap::new();
    for i in 0..2u64 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        members.insert(
            i + 1,
            Member {
                raft_url: url,
                ldap_url: format!("ldap://n{}:389", i + 1),
                api_url: String::new(),

                spki: None,
            },
        );
        listeners.push(l);
    }
    let mut clusters = Vec::new();
    let mut dirs = Vec::new();
    let mut rafts: Vec<TalaanRaft> = Vec::new();
    for (i, l) in listeners.into_iter().enumerate() {
        let cl = Cluster::new(i as u64 + 1);
        let store = talaan_store_redb::RedbStore::open(&tmp[i].path().join("talaan.redb")).unwrap();
        let fwd = HttpForwarder::new(cl.clone(), forwarder_secret.into(), None).unwrap();
        let dir = Arc::new(
            Directory::new(
                Arc::new(store),
                vec![],
                SUFFIX,
                "cn=admin,dc=example,dc=org",
                "pw",
            )
            .unwrap()
            .with_consensus(cl.consensus())
            .with_forwarder(Arc::new(fwd)),
        );
        let raft = cl
            .start(dir.clone(), tmp[i].path(), HttpNetwork::new(SECRET.into()))
            .await
            .unwrap();
        let log = forwarded.clone();
        let app = http::router(raft.clone(), SECRET.into(), cl.access())
            .merge(forward::router(dir.clone(), SECRET.into(), cl.access()))
            .layer(axum::middleware::from_fn(
                move |req: axum::extract::Request, next: axum::middleware::Next| {
                    let log = log.clone();
                    async move {
                        if req.uri().path() == "/raft/forward" {
                            log.lock().unwrap().push(
                                req.headers()
                                    .get(axum::http::header::AUTHORIZATION)
                                    .map(|v| v.to_str().unwrap().to_string()),
                            );
                        }
                        next.run(req).await
                    }
                },
            ));
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        clusters.push(cl);
        dirs.push(dir);
        rafts.push(raft);
    }
    rafts[0].initialize(members).await.unwrap();

    let start = Instant::now();
    let leader = loop {
        if let Some(i) = rafts.iter().position(|r| {
            let st = talaan_raft::status(r);
            st.leader == Some(st.id)
        }) {
            break i;
        }
        assert!(start.elapsed() < Duration::from_secs(20), "no leader");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let follower = 1 - leader;
    // A fresh leader answers "unavailable" until it has applied its first entry: retry the bootstrap.
    let d = dirs[leader].clone();
    loop {
        let d = d.clone();
        match tokio::task::spawn_blocking(move || d.bootstrap(&[SUFFIX.to_string()]))
            .await
            .unwrap()
        {
            Ok(()) => break,
            Err(DirError::Unavailable(_)) if start.elapsed() < Duration::from_secs(20) => {
                tokio::time::sleep(Duration::from_millis(100)).await
            }
            Err(e) => panic!("bootstrap: {e:?}"),
        }
    }

    let dir = dirs[follower].clone();
    let entry = Entry::new(format!("uid=via,ou=people,{SUFFIX}"))
        .with("objectClass", &["top", "inetOrgPerson"])
        .with("uid", &["via"])
        .with("cn", &["via"])
        .with("sn", &["via"]);
    let result = tokio::task::spawn_blocking(move || {
        dir.add(&Principal::Admin("cn=test".into()), entry)
            .map(|_| ())
    })
    .await
    .unwrap();
    let seen = forwarded.lock().unwrap().clone();
    (result, seen)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_forwarder_sends_no_authorization_with_an_empty_secret() {
    let (result, seen) = tokio::time::timeout(T, write_through_follower(""))
        .await
        .expect("timed out");
    // The leader's route refuses the request (401): nothing was applied.
    assert!(
        matches!(&result, Err(DirError::Unavailable(m)) if m.contains("refused the cluster secret")),
        "{result:?}"
    );
    assert_eq!(
        seen,
        vec![None::<String>],
        "an empty secret sends no Authorization header"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_forwarder_sends_the_bearer_with_a_secret() {
    let (result, seen) = tokio::time::timeout(T, write_through_follower(SECRET))
        .await
        .expect("timed out");
    result.unwrap_or_else(|e| panic!("the write was not forwarded: {e:?}"));
    assert_eq!(seen, [Some(format!("Bearer {SECRET}"))]);
}
