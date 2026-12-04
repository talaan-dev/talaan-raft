//! Evidence for the 0.7.0 certificate design (review findings F1 and F2): what a member knows
//! about the sender when a Raft append arrives. These tests assert today's openraft behaviour;
//! the certificate rules must work with it.
//!
//! - F2: a follower that missed the entry adding member N receives N's appends while N is not
//!   in its membership yet. A rule "the sender must be in the receiver's current membership"
//!   would refuse the very append that teaches it about N.
//! - F1: after a failover the leader is not the lowest configured member, and a learner added
//!   then gets its first append from that leader: a static "configured leader" anchor is wrong.

use openraft::alias::{SnapshotOf, VoteOf};
use openraft::errors::{RPCError, ReplicationClosed, StreamingError, Unreachable};
use openraft::network::{RPCOption, RaftNetworkFactory, v2::RaftNetworkV2};
use openraft::raft::{
    AppendEntriesRequest, AppendResult, SnapshotResponse, TransferLeaderRequest,
    TransferLeaderResponse, VoteRequest, VoteResponse,
};
use openraft::rt::WatchReceiver;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io::Cursor;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use talaan_core::Directory;
use talaan_raft::{Cluster, Member, TalaanRaft, TypeConfig};

/// One append as the receiver saw it.
#[derive(Debug, Clone)]
struct Seen {
    to: u64,
    from: u64,
    /// Whether `from` was in the receiver's membership (voters or learners) on arrival.
    known: bool,
    entries: usize,
}

#[derive(Clone, Default)]
struct Probe {
    nodes: Arc<Mutex<HashMap<u64, TalaanRaft>>>,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Probe {
    fn add(&self, id: u64, raft: TalaanRaft) {
        self.nodes.lock().unwrap().insert(id, raft);
    }
    fn cut(&self, id: u64) -> Option<TalaanRaft> {
        self.nodes.lock().unwrap().remove(&id)
    }
    fn seen_by(&self, to: u64) -> Vec<Seen> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.to == to)
            .cloned()
            .collect()
    }
}

struct Client {
    target: u64,
    net: Probe,
}

#[derive(Debug)]
struct Down(u64);
impl std::fmt::Display for Down {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "member {} is unreachable", self.0)
    }
}
impl std::error::Error for Down {}

impl Client {
    fn peer(&self) -> Result<TalaanRaft, Unreachable<TypeConfig>> {
        self.net
            .nodes
            .lock()
            .unwrap()
            .get(&self.target)
            .cloned()
            .ok_or_else(|| Unreachable::new(&Down(self.target)))
    }
}

impl RaftNetworkFactory<TypeConfig> for Probe {
    type Network = Client;
    async fn new_client(&mut self, target: u64, _node: &Member) -> Client {
        Client {
            target,
            net: self.clone(),
        }
    }
}

fn down(e: impl std::error::Error + 'static) -> Unreachable<TypeConfig> {
    Unreachable::new(&e)
}

impl RaftNetworkV2<TypeConfig> for Client {
    type SnapshotData = Cursor<Vec<u8>>;

    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        _: RPCOption,
    ) -> Result<AppendResult<TypeConfig>, RPCError<TypeConfig>> {
        let peer = self.peer()?;
        let from = rpc.vote.leader_id().voted_for;
        let known = {
            let m = peer.metrics();
            let m = m.borrow_watched();
            m.membership_config.membership().get_node(&from).is_some()
        };
        self.net.seen.lock().unwrap().push(Seen {
            to: self.target,
            from,
            known,
            entries: rpc.entries.len(),
        });
        peer.append_entries(rpc)
            .await
            .map_err(|e| RPCError::Unreachable(down(e)))
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        _: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        let peer = self.peer()?;
        peer.vote(rpc)
            .await
            .map_err(|e| RPCError::Unreachable(down(e)))
    }

    async fn pre_vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        _: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        let peer = self.peer()?;
        peer.pre_vote(rpc)
            .await
            .map_err(|e| RPCError::Unreachable(down(e)))
    }

    /// The test hands leadership over on purpose (`LocalNetwork` has no transfer RPC).
    async fn transfer_leader(
        &mut self,
        req: TransferLeaderRequest<TypeConfig>,
        _: RPCOption,
    ) -> Result<TransferLeaderResponse<TypeConfig>, RPCError<TypeConfig>> {
        let peer = self.peer()?;
        peer.handle_transfer_leader(req)
            .await
            .map_err(|e| RPCError::Unreachable(down(e)))
    }

    async fn full_snapshot(
        &mut self,
        vote: VoteOf<TypeConfig>,
        snapshot: SnapshotOf<TypeConfig, Cursor<Vec<u8>>>,
        _cancel: impl Future<Output = ReplicationClosed> + Send + 'static,
        _: RPCOption,
    ) -> Result<SnapshotResponse<TypeConfig>, StreamingError<TypeConfig>> {
        let peer = self.peer()?;
        peer.install_full_snapshot(vote, snapshot)
            .await
            .map_err(|e| StreamingError::Unreachable(down(e)))
    }
}

fn member(id: u64) -> Member {
    Member {
        raft_url: format!("local://{id}"),
        ldap_url: format!("ldap://n{id}:389"),
        api_url: format!("http://n{id}:8080"),
    }
}

async fn boot(id: u64, data: &Path, net: &Probe) -> (TalaanRaft, Cluster) {
    let store = talaan_store_redb::RedbStore::open(&data.join("talaan.redb")).unwrap();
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
    let raft = cluster.start(dir, data, net.clone()).await.unwrap();
    net.add(id, raft.clone());
    (raft, cluster)
}

async fn until<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "timed out: {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn leader(r: &TalaanRaft) -> Option<u64> {
    talaan_raft::status(r).leader
}

/// Hand leadership from `from` (the leader) to `to`, and wait until `to` leads.
async fn hand_over(from: &TalaanRaft, to: &TalaanRaft, to_id: u64) {
    let start = Instant::now();
    while leader(to) != Some(to_id) {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "timed out: member {to_id} leads"
        );
        from.trigger().transfer_leader(to_id).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

fn knows(r: &TalaanRaft, id: u64) -> bool {
    let m = r.metrics();
    let m = m.borrow_watched();
    m.membership_config.membership().get_node(&id).is_some()
}

/// Members 1–3, formed by every member as at start; member 1 is made leader.
async fn three(net: &Probe, tmp: &[tempfile::TempDir]) -> Vec<TalaanRaft> {
    let mut rafts = Vec::new();
    let mut clusters = Vec::new();
    for (i, t) in tmp.iter().take(3).enumerate() {
        let (r, c) = boot(i as u64 + 1, t.path(), net).await;
        rafts.push(r);
        clusters.push(c);
    }
    let all: BTreeMap<u64, Member> = (1..=3).map(|id| (id, member(id))).collect();
    for c in &clusters {
        c.form(all.clone()).await.unwrap();
    }
    let l = until("a leader", || leader(&rafts[0])).await;
    if l != 1 {
        hand_over(&rafts[(l - 1) as usize], &rafts[0], 1).await;
    }
    rafts
}

/// F2: partition member 3, add member 4 as a voter, fail over to 4, heal. Member 3 receives
/// 4's appends while 4 is not in its membership yet, and still catches up today.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f2_a_stale_follower_hears_from_a_leader_it_does_not_know_yet() {
    let tmp: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
    let net = Probe::default();
    let rafts = three(&net, &tmp).await;

    let r3 = net.cut(3).unwrap(); // partitioned: receives nothing
    let (r4, _c4) = boot(4, tmp[3].path(), &net).await;
    talaan_raft::add_member(&rafts[0], 4, member(4), true)
        .await
        .unwrap();
    assert!(!knows(&r3, 4), "member 3 missed the change adding 4");

    hand_over(&rafts[0], &r4, 4).await;

    net.add(3, r3.clone()); // heal
    until("member 3 learns about 4", || knows(&r3, 4).then_some(())).await;
    until("member 3 follows 4", || {
        (leader(&r3) == Some(4)).then_some(())
    })
    .await;

    let from4: Vec<Seen> = net.seen_by(3).into_iter().filter(|s| s.from == 4).collect();
    let first = from4.first().expect("member 4 sent member 3 appends");
    assert!(
        !first.known,
        "F2: member 4's first append reached member 3 before 3 knew 4 ({first:?}); \
         a current-membership check would refuse it"
    );
    eprintln!(
        "F2 evidence: appends 4→3 = {}, unknown sender on {} of them, first carried {} entries",
        from4.len(),
        from4.iter().filter(|s| !s.known).count(),
        first.entries
    );
}

/// F1: after failing over to member 2, a new learner 5 gets its first append from member 2,
/// not from member 1 (the lowest configured id), and member 1, once removed, is still alive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f1_a_new_learner_hears_from_whoever_leads_not_the_configured_member() {
    let tmp: Vec<_> = (0..5).map(|_| tempfile::tempdir().unwrap()).collect();
    let net = Probe::default();
    let rafts = three(&net, &tmp).await;

    hand_over(&rafts[0], &rafts[1], 2).await;
    talaan_raft::remove_member(&rafts[1], 1).await.unwrap();
    until("member 1 is out", || (!knows(&rafts[1], 1)).then_some(())).await;

    let (r5, _c5) = boot(5, tmp[4].path(), &net).await;
    talaan_raft::add_member(&rafts[1], 5, member(5), false)
        .await
        .unwrap();
    until("member 5 learns its membership", || {
        knows(&r5, 2).then_some(())
    })
    .await;

    let to5 = net.seen_by(5);
    let first = to5.first().expect("member 5 got appends");
    assert_eq!(
        first.from, 2,
        "F1: the first append to a new learner comes from the current leader (2), not member 1"
    );
    assert!(
        !first.known,
        "and the learner knew no membership when it arrived"
    );
    assert!(
        to5.iter().all(|s| s.from != 1),
        "removed member 1 sent nothing here"
    );
    // Member 1 is removed but still running, with whatever credentials it holds.
    assert!(net.nodes.lock().unwrap().contains_key(&1));
    eprintln!(
        "F1 evidence: appends to 5 came from {:?}",
        to5.iter()
            .map(|s| s.from)
            .collect::<std::collections::BTreeSet<_>>()
    );
}
