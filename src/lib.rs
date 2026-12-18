//! Automatic failover for Talaan: several directory servers form one Raft cluster.
//!
//! Talaan's core validates a write on the leader, then hands the resulting batch of events to
//! the [`Consensus`] port. This crate is that port's adapter: it agrees on the batch with a
//! majority through openraft, and every member applies it with `Directory::apply_committed`.
//! The Raft log lives in its own small redb file. Talaan's event log is the state machine, so it
//! only ever holds committed writes, and a member can lag behind but never has to roll back.
//!
//! The network is openraft's `RaftNetworkFactory` port. [`local::LocalNetwork`] connects members
//! in one process (for tests); an HTTP adapter connects real servers.

mod access;
pub mod forward;
pub mod http;
pub mod local;
mod seed;
mod store;
pub mod tls;

pub use access::{Access, RELEASE_MAX_AGE};
pub use http::Auth;

use openraft::LogIdOptionExt;
use openraft::Raft;
use openraft::network::v2::RaftNetworkV2;
use openraft::rt::WatchReceiver;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Cursor};
use std::path::Path;
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;
use talaan_core::{Consensus, DirError, Directory, DirectoryEvent, PendingEvent};

pub use seed::seed;
pub use store::{LogStore, StateMachine};

/// How to reach a member.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    /// Where peers send Raft messages.
    pub raft_url: String,
    /// Sent to clients as the LDAP referral while this member leads.
    pub ldap_url: String,
    /// Talaan's HTTP API on this member (failed-login reports go to the leader's).
    pub api_url: String,
    /// The SPKI pin (`sha256/<base64>`) of the member certificate this record is bound to. Set by the
    /// admin at `add_member` (required in certificate modes), changed only by `rebind_member`. `None` for a
    /// record written before the binding existed, or in a cluster without certificates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spki: Option<String>,
}

/// One directory operation with its side effects, as the leader validated it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Batch(pub Vec<PendingEvent>);

impl fmt::Display for Batch {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "batch of {} events", self.0.len())
    }
}

/// One Raft log entry's payload. `Events` is the 0.7.1 payload unchanged: a bare JSON array. `Revoke`
/// and `Compact` are JSON objects, which a 0.7.1 member refuses to decode (so it fails loudly, never
/// by skipping). Untagged: the array and the objects have different shapes, and the two objects
/// have different keys.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Entry {
    Events(Batch),
    Revoke(Revoke),
    Compact(Compact),
}

/// Remove member `revoke` from the cluster: its traffic is refused from the moment this commits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revoke {
    pub revoke: u64,
}

/// Cut the directory's history: every member removes what is older than `compact.before`, keeping
/// each DN's newest event below it. The leader picks each cut (see [`Cluster::compact`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Compact {
    pub compact: CutBody,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CutBody {
    pub before: u64,
}

impl Compact {
    pub fn before(before: u64) -> Self {
        Self {
            compact: CutBody { before },
        }
    }
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Entry::Events(b) => write!(f, "{b}"),
            Entry::Revoke(r) => write!(f, "revoke member {}", r.revoke),
            Entry::Compact(c) => write!(f, "compact history before {}", c.compact.before),
        }
    }
}

/// The directory's history compaction, as the Raft state machine drives it. The caller backs it
/// with the same store the [`Directory`] uses (talaan-store-redb's `RedbStore` has both methods).
pub trait Compactor: Send + Sync {
    /// Remove history before `before`, as `RedbStore::compact` does: clamped to head + 1, a no-op
    /// at or below the scan point, idempotent. Returns the events removed.
    fn compact(&self, before: u64) -> io::Result<u64>;
    /// The sequence the last compaction scanned to (0 if never compacted).
    fn compacted_scanned(&self) -> io::Result<u64>;
}

/// The result of one compaction window ([`Cluster::compact`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactStep {
    /// The scan point after this window was committed (or already was, when nothing was done).
    pub scanned: u64,
    /// Whether the scan point has reached the requested cut.
    pub done: bool,
}

/// Maximum sequence span of one compaction window (a single `Compact` entry). Measured on WSL2 at
/// 64 MiB (pooled p99 about 0.6 s per window). The n1 release gate is not run yet.
pub const COMPACT_WINDOW: u64 = 1000;

/// Timings from the Raft state machine, for metrics. Every method defaults to doing nothing; a
/// [`Cluster`] with no observer reports nothing. Durations are wall seconds; label values are the
/// fixed strings named on each method. Set with [`Cluster::with_observer`].
pub trait Observer: Send + Sync {
    /// One apply's critical section, including its wait for the apply lock. `kind` is `compact`
    /// for a Compact entry and `events` for every other entry (events, membership, revoke, blank).
    fn apply(&self, _kind: &str, _seconds: f64) {}
    /// Time waiting for the state machine lock. `op` is `apply`, `compact`, `build_final` or
    /// `install`. The observer runs after the lock is released, so it never extends the hold.
    fn lock_wait(&self, _op: &str, _seconds: f64) {}
    /// Time the state machine lock was held. `section` is `compact`, `build_final` or
    /// `install_step`. The observer runs after the lock is released.
    fn lock_hold(&self, _section: &str, _seconds: f64) {}
    /// A whole snapshot build (its lock waits included), with the size of the body it made.
    fn snapshot_build(&self, _seconds: f64, _body_bytes: usize) {}
    /// A snapshot build that failed, after `seconds`. No body was made, so only the time is reported.
    fn snapshot_build_failed(&self, _seconds: f64) {}
}

/// Bucket edges (seconds) for the duration histograms an [`Observer`] feeds: 1 ms to 60 s. Each
/// threshold a gate uses (50 ms, 1 s, 5 s, 10 s) is an exact edge, so its p99 test can be decided.
pub const LATENCY_BUCKETS_SECONDS: [f64; 14] = [
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0,
];

/// The observer a Cluster uses when none was set.
struct Silent;

impl Observer for Silent {}

openraft::declare_raft_types!(
    pub TypeConfig:
        D = Entry,
        R = Vec<DirectoryEvent>,
        Node = Member,
        // Standard Raft: one leader per term. The default ("advanced") orders leaders of the
        // same term by node id, so a restarted member with a higher id could depose a healthy
        // leader without raising the term (the failover test caught it).
        LeaderId = openraft::impls::leader_id_std::LeaderId<Self::Term, Self::NodeId>,
);

pub type TalaanRaft = Raft<TypeConfig, StateMachine>;

struct Shared {
    id: u64,
    raft: OnceLock<TalaanRaft>,
    rt: OnceLock<tokio::runtime::Handle>,
    write_timeout: Duration,
    snapshot_every: OnceLock<u64>,
    // Weak: the Directory holds this cluster (as its Consensus), so a strong link back would
    // be a cycle that never frees the store.
    dir: OnceLock<Weak<Directory>>,
    access: Arc<Access>,
    compactor: OnceLock<Arc<dyn Compactor>>,
    observer: OnceLock<Arc<dyn Observer>>,
}

/// One member of a cluster. Create it, give [`Cluster::consensus`] to the `Directory`, then
/// [`Cluster::start`] it with that `Directory`.
/// How long sending one snapshot to a member may take (it carries the whole event log).
pub const SNAPSHOT_TIMEOUT_MS: u64 = 10 * 60 * 1000;

/// Raft timing (ms). Heartbeats every 100 ms; a follower starts an election after 500-1000 ms
/// without one. openraft gives every append and heartbeat RPC a TTL of one heartbeat interval.
pub const HEARTBEAT_MS: u64 = 100;
pub const ELECTION_TIMEOUT_MIN_MS: u64 = 500;
pub const ELECTION_TIMEOUT_MAX_MS: u64 = 1000;
/// How long an append that carries entries may wait for a follower's answer (a heartbeat keeps
/// openraft's TTL). Longer than one heartbeat, so a follower busy writing to disk isn't counted
/// as failed; shorter than the election minimum, so a stuck append never outlasts an election.
pub const APPEND_TIMEOUT_MS: u64 = 400;
const _: () =
    assert!(APPEND_TIMEOUT_MS > HEARTBEAT_MS && APPEND_TIMEOUT_MS < ELECTION_TIMEOUT_MIN_MS);

#[derive(Clone)]
pub struct Cluster {
    shared: Arc<Shared>,
}

impl Cluster {
    /// Whether this member's Raft state (in `data_dir`) has never been part of a cluster: no
    /// vote and no log entry yet. Better than "raft.redb exists" for lost-data checks, since a
    /// start that fails after opening the store leaves the file behind. Call it before `start`.
    pub fn is_new(data_dir: &Path) -> Result<bool, String> {
        store::is_new(&data_dir.join("raft.redb"))
    }

    /// `id` must be unique and never reused for a member that starts from empty data.
    pub fn new(id: u64) -> Self {
        Self {
            shared: Arc::new(Shared {
                id,
                raft: OnceLock::new(),
                rt: OnceLock::new(),
                write_timeout: Duration::from_secs(10),
                snapshot_every: OnceLock::new(),
                dir: OnceLock::new(),
                access: Arc::new(Access::new(id)),
                compactor: OnceLock::new(),
                observer: OnceLock::new(),
            }),
        }
    }

    /// The release this member reports, and the first release that may take part in certificates
    /// (the version gate). Without it the gate fails closed: no Revoke, no format-2
    /// snapshot, and `add_member` refuses every joiner. Call before `start`; only the first call counts.
    pub fn with_release(self, own: &str, min: &str) -> Self {
        self.shared.access.set_release(own, min);
        self
    }

    /// The member's shared access state: the revoked set and the release cache.
    pub fn access(&self) -> Arc<Access> {
        self.shared.access.clone()
    }

    /// The store's compaction, which this member needs to apply a `Compact` entry and to cut
    /// history itself. Call before `start`; a member without one refuses to cut or install a
    /// format-3 snapshot, and it logs (does not apply) a `Compact` entry it receives.
    pub fn with_compactor(self, compactor: Arc<dyn Compactor>) -> Self {
        if self.shared.compactor.set(compactor).is_ok() {
            self.shared.access.set_compacts();
        }
        self
    }

    /// Reports the state machine's timings to `observer` (see [`Observer`]). Only the first call counts.
    pub fn with_observer(self, observer: Arc<dyn Observer>) -> Self {
        let _ = self.shared.observer.set(observer);
        self
    }

    /// Snapshot (and drop older Raft log entries) every `n` entries instead of every 10 000.
    /// `n` must be at least 1: [`Cluster::start`] refuses 0.
    pub fn with_snapshot_every(self, n: u64) -> Self {
        let _ = self.shared.snapshot_every.set(n);
        self
    }

    pub fn consensus(&self) -> Arc<dyn Consensus> {
        Arc::new(RaftConsensus(self.shared.clone()))
    }

    /// Open `raft.redb` in `data_dir` and join the network. Call once, inside a Tokio runtime.
    pub async fn start<N>(
        &self,
        dir: Arc<Directory>,
        data_dir: &Path,
        network: N,
    ) -> Result<TalaanRaft, String>
    where
        N: openraft::RaftNetworkFactory<TypeConfig>,
        N::Network: RaftNetworkV2<TypeConfig, SnapshotData = Cursor<Vec<u8>>>,
    {
        let every = self.shared.snapshot_every.get().copied().unwrap_or(10_000);
        if every == 0 {
            // openraft would snapshot at every commit, and a snapshot is the whole event log.
            return Err(
                "snapshot_every = 0: give at least 1 (Raft log entries between snapshots; the default is 10000)"
                    .into(),
            );
        }
        let _ = self.shared.dir.set(Arc::downgrade(&dir));
        let path = data_dir.join("raft.redb");
        let id = self.shared.id;
        let access = self.shared.access.clone();
        let compactor = self.shared.compactor.get().cloned();
        let observer = self
            .shared
            .observer
            .get()
            .cloned()
            .unwrap_or_else(|| Arc::new(Silent));
        let (log, sm) = tokio::task::spawn_blocking(move || {
            store::open_observed(&path, dir, id, access, compactor, observer)
        })
        .await
        .map_err(|e| e.to_string())??;
        let config = openraft::Config {
            cluster_name: "talaan".into(),
            heartbeat_interval: HEARTBEAT_MS,
            election_timeout_min: ELECTION_TIMEOUT_MIN_MS,
            election_timeout_max: ELECTION_TIMEOUT_MAX_MS,
            // A member that restarts or is cut off must not depose a healthy leader.
            enable_pre_vote: Some(true),
            snapshot_policy: openraft::SnapshotPolicy::LogsSinceLast(every),
            // A snapshot is the whole event log in one HTTP request; openraft's default (200 ms)
            // gives the request 150 ms, so any real snapshot over a real network timed out.
            install_snapshot_timeout: SNAPSHOT_TIMEOUT_MS,
            max_in_snapshot_log_to_keep: every / 10,
            ..Default::default()
        }
        .validate()
        .map_err(|e| e.to_string())?;
        // Every send goes through the revoked-member guard, whatever network the caller passed.
        let network = access::Guard {
            inner: network,
            access: self.shared.access.clone(),
        };
        let raft = Raft::new(self.shared.id, Arc::new(config), network, log, sm)
            .await
            .map_err(|e| e.to_string())?;
        let _ = self.shared.rt.set(tokio::runtime::Handle::current());
        self.shared
            .raft
            .set(raft.clone())
            .map_err(|_| "cluster already started".to_string())?;
        self.shared.access.set_raft(raft.clone());
        Ok(raft)
    }

    /// The ids this member admits in certificate mode before it has a committed membership. A joiner has
    /// no founder list of its own, so the binary gives it one here: the founding member ids. Without it,
    /// an uninitialized member admits no certificate peer (fail closed), so its first messages from the
    /// leader are refused. `form` sets it from the founders. Once a membership is committed, only its
    /// voters and learners are admitted.
    pub fn admit_before_membership(self, ids: impl IntoIterator<Item = u64>) -> Self {
        self.shared.access.set_admit(ids);
        self
    }

    /// Form the cluster from a fixed member list, as in a StatefulSet. Call it on every member
    /// with the same list at every start: once the cluster exists it does nothing.
    pub async fn form(&self, members: BTreeMap<u64, Member>) -> Result<(), String> {
        let raft = self.raft().ok_or("cluster not started")?;
        if !members.contains_key(&self.shared.id) {
            return Err(format!(
                "member {} is not in the member list; a new member must be added with `cluster add`, not formed",
                self.shared.id
            ));
        }
        // The founders are the ids an uninitialized member admits in certificate mode.
        self.shared.access.set_admit(members.keys().copied());
        let initialized = || async { raft.is_initialized().await.map_err(|e| e.to_string()) };
        if initialized().await? {
            return Ok(());
        }
        match raft.initialize(members).await {
            Ok(()) => Ok(()),
            // Another member formed it first.
            Err(_) if initialized().await? => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn id(&self) -> u64 {
        self.shared.id
    }

    pub fn directory(&self) -> Option<Arc<Directory>> {
        self.shared.dir.get()?.upgrade()
    }

    /// Ok when this member leads and may take writes now (the same check writes go through).
    pub fn writable(&self) -> Result<(), DirError> {
        RaftConsensus(self.shared.clone()).writable()
    }

    /// The runtime this member's Raft runs on (set by `start`): for sync callers on blocking
    /// threads, such as the write forwarder.
    pub fn runtime(&self) -> Option<tokio::runtime::Handle> {
        self.shared.rt.get().cloned()
    }

    pub fn raft(&self) -> Option<&TalaanRaft> {
        self.shared.raft.get()
    }

    /// The current leader's member record, when there is one.
    pub fn leader(&self) -> Option<Member> {
        leader(self.shared.raft.get()?).map(|(_, m)| m)
    }

    /// One compaction window toward `before` : the cut is `min(before, head + 1,
    /// scanned + COMPACT_WINDOW)`, picked here and written into the entry, so members do not
    /// compute it. Run on the leader: on another member, or when leadership is lost during the
    /// read barrier, it returns `NotLeader` with the leader when known. Refused (not an error in
    /// the cluster) while a membership change is uncommitted, while the version gate does not
    /// pass, or when the read barrier loses quorum or does not settle within 10 s. Call again
    /// until `done`. The final call reports `done: false` (with the same `scanned`) while the cut's
    /// snapshot is not in place yet; call again with the same cut.
    pub async fn compact(&self, before: u64) -> Result<CompactStep, MemberError> {
        let raft = self
            .raft()
            .ok_or_else(|| MemberError::Refused("cluster not started".into()))?;
        let (Some(compactor), Some(dir)) = (self.shared.compactor.get(), self.directory()) else {
            return Err(MemberError::Refused(
                "this member has no compactor (Cluster::with_compactor)".into(),
            ));
        };
        let _one = MEMBERSHIP.lock().await;
        ensure_leader(raft)?;
        // ReadIndex, never a relaxed read: the scan point below must include every committed window.
        read_barrier(raft).await?;
        let (effective, committed) = {
            let m = raft.metrics();
            let m = m.borrow_watched();
            (
                m.membership_config.clone(),
                m.committed_membership_config.clone(),
            )
        };
        if effective != committed {
            return Err(MemberError::Refused(
                "a membership change is not committed yet; the compaction window waits for it"
                    .into(),
            ));
        }
        let scanned = compactor
            .compacted_scanned()
            .map_err(|e| MemberError::Refused(e.to_string()))?;
        let head = dir
            .store()
            .head()
            .map_err(|e| MemberError::Refused(e.to_string()))?;
        let cut = before.min(head + 1);
        if scanned >= cut {
            // A retry after an ambiguous final window lands here: the cut's snapshot is ensured here too.
            // Applied at the start covers the Compact entry, since the scan point already reached the cut.
            let done = self.cut_snapshot_in_place(raft, None).await?;
            return Ok(CompactStep { scanned, done });
        }
        if !self.gate_passes(committed.membership().nodes().map(|(n, _)| *n)) {
            return Err(gate_refusal());
        }
        let window = cut.min(scanned + COMPACT_WINDOW);
        let write = raft.client_write(Entry::Compact(Compact::before(window)));
        let entry = match tokio::time::timeout(self.shared.write_timeout, write).await {
            Ok(Ok(resp)) => resp.log_id.index(),
            Ok(Err(e)) => return Err(member_err(e)),
            Err(_) => {
                return Err(MemberError::Refused(
                    "no majority confirmed the compaction window in time; retry with the same cut"
                        .into(),
                ));
            }
        };
        let done = window >= cut;
        if done {
            // One snapshot for the whole run, once it has reached the cut. Each window is in the log
            // until then, and a stale snapshot is still served (it is self-contained). The snapshot must
            // cover this window's own entry, so the wait is for its index.
            let done = self.cut_snapshot_in_place(raft, Some(entry)).await?;
            return Ok(CompactStep {
                scanned: window,
                done,
            });
        }
        Ok(CompactStep {
            scanned: window,
            done: false,
        })
    }

    /// Whether the version gate passes for the committed members (the same test `compact` makes).
    fn gate_passes(&self, ids: impl IntoIterator<Item = u64>) -> bool {
        self.shared.access.compaction_ok(ids)
    }

    /// Makes sure the stored snapshot covers the cut's log `entry` (or, without one, the applied log).
    /// A trigger can be declined (an install) or absorbed by an older build, so this asks and waits,
    /// bounded by the write timeout. `Ok(false)`: not in place yet; the caller reports `done: false`
    /// and the next call with the same cut asks again. A trigger the version gate declined is the
    /// gate's own refusal.
    async fn cut_snapshot_in_place(
        &self,
        raft: &TalaanRaft,
        entry: Option<u64>,
    ) -> Result<bool, MemberError> {
        let (target, stored, nodes) = {
            let m = raft.metrics();
            let m = m.borrow_watched();
            let nodes: Vec<u64> = m
                .committed_membership_config
                .membership()
                .nodes()
                .map(|(n, _)| *n)
                .collect();
            (entry.or(m.last_applied.index()), m.snapshot.index(), nodes)
        };
        let Some(target) = target else {
            return Ok(true);
        };
        if stored.is_some_and(|s| s >= target) {
            return Ok(true);
        }
        raft.trigger()
            .snapshot()
            .await
            .map_err(|e| MemberError::Refused(format!("the snapshot trigger failed: {e}")))?;
        let in_place = raft
            .wait(Some(self.shared.write_timeout))
            .metrics(
                |m| m.snapshot.index().is_some_and(|s| s >= target),
                "the cut's snapshot",
            )
            .await
            .is_ok();
        if in_place {
            return Ok(true);
        }
        if !self.gate_passes(nodes) {
            return Err(gate_refusal());
        }
        Ok(false)
    }
}

/// The version gate's refusal (422 to HTTP clients: the CLI retries it for a bounded time).
fn gate_refusal() -> MemberError {
    MemberError::Refused(
        "the version gate does not pass: a member's release is unknown or older than compaction needs, or a member has no compactor"
            .into(),
    )
}

/// What `GET /raft/status` reports.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    pub id: u64,
    /// Leader, Follower, Candidate or Learner.
    pub state: String,
    pub leader: Option<u64>,
    pub term: u64,
    pub last_applied: Option<u64>,
    pub voters: Vec<u64>,
    pub members: BTreeMap<u64, Member>,
    /// The release the member runs. A 0.7.1 member reports none, which the version gate counts as old.
    #[serde(default)]
    pub release: Option<String>,
    /// The Raft routes' admission mode: `secret`, `both` or `certs`. Absent from a member that predates it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// SPKI pins of the member intermediates this member accepts (certificate mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_member_spki: Option<Vec<String>>,
    /// SPKI pin of the intermediate that signed this member's own Raft certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_issuer_spki: Option<String>,
}

pub fn status(raft: &TalaanRaft) -> Status {
    let m = raft.metrics();
    let m = m.borrow_watched();
    Status {
        id: m.id,
        state: format!("{:?}", m.state),
        leader: m.current_leader,
        term: m.current_term,
        last_applied: m.last_applied.as_ref().map(|l| l.index),
        voters: m.membership_config.voter_ids().collect(),
        members: m
            .membership_config
            .nodes()
            .map(|(id, n)| (*id, n.clone()))
            .collect(),
        release: None,
        mode: None,
        accepted_member_spki: None,
        cert_issuer_spki: None,
    }
}

/// A client for release reads: it never follows a redirect, so a read goes only to the URL it was given.
/// With `ca_pem`, it trusts only the certificates in that PEM (as `http::client`).
pub fn release_client(ca_pem: Option<&[u8]>) -> Result<reqwest::Client, String> {
    release_client_with_identity(ca_pem, None)
}

/// [`release_client`] that also presents `identity` (this member's certificate and key). A TLS listener
/// asks for a client certificate at the handshake, so a member in certificate mode reads a joiner's
/// release with it. `None` is `release_client`.
pub fn release_client_with_identity(
    ca_pem: Option<&[u8]>,
    identity: Option<reqwest::Identity>,
) -> Result<reqwest::Client, String> {
    http::client_builder_with_identity(ca_pem, identity)?
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(2))
        .build()
        .map_err(|e| format!("release client: {e}"))
}

/// Ask every other member of the cluster for its `release` and record it in `access`. Revoked members
/// are not asked at all. A member that cannot be asked, or reports none, is recorded as unknown: old,
/// for the gate. `client` comes from [`release_client`].
pub async fn poll_releases(raft: &TalaanRaft, access: &Access, client: &reqwest::Client) {
    let st = status(raft);
    for (id, m) in st
        .members
        .iter()
        .filter(|(id, _)| **id != st.id && !access.is_revoked(**id))
    {
        let release = fetch_release(client, &m.raft_url).await;
        let compacts = fetch_compacts(client, &m.raft_url).await;
        access.observe_poll(*id, release, compacts);
    }
}

/// Whether a member reports a compactor on `GET /raft/compaction`. Unreachable or unknown counts as
/// no: the cut waits for it.
/// `Err` when the member cannot be reached; an answer that is not a compactor is `Ok(false)`.
pub(crate) async fn fetch_compacts(client: &reqwest::Client, raft_url: &str) -> Result<bool, ()> {
    let url = format!("{}/raft/compaction", raft_url.trim_end_matches('/'));
    let Ok(resp) = client.get(url).send().await else {
        return Err(());
    };
    Ok(resp.json::<bool>().await.unwrap_or(false))
}

/// The `release` a member reports on `GET /raft/release`: `Ok(None)` when it reports none (or
/// refuses the route), `Err` when it cannot be reached. No credential is sent: the route exposes
/// only the release string.
pub(crate) async fn fetch_release(
    client: &reqwest::Client,
    raft_url: &str,
) -> Result<Option<String>, ()> {
    let url = format!("{}/raft/release", raft_url.trim_end_matches('/'));
    let Ok(mut r) = client.get(url).send().await else {
        return Err(());
    };
    if !r.status().is_success() {
        return Ok(None);
    }
    // The answer is one JSON string or null: a peer that sends more is not read past the cap.
    let mut body = Vec::new();
    loop {
        match r.chunk().await {
            Ok(Some(chunk)) if body.len() + chunk.len() <= RELEASE_BODY_MAX => {
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            _ => return Ok(None),
        }
    }
    Ok(serde_json::from_slice::<Option<String>>(&body)
        .ok()
        .flatten())
}

/// The largest `/raft/release` answer read from a peer (bytes).
const RELEASE_BODY_MAX: usize = 4 * 1024;

/// Why a membership change did not happen.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum MemberError {
    /// Only the leader changes membership; ask this member (None: no leader yet).
    NotLeader(Option<Member>),
    Refused(String),
}

impl fmt::Display for MemberError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            MemberError::NotLeader(Some(m)) => write!(f, "not the leader; ask {}", m.raft_url),
            MemberError::NotLeader(None) => write!(f, "no leader elected yet"),
            MemberError::Refused(m) => f.write_str(m),
        }
    }
}

fn member_err(
    e: openraft::errors::RaftError<TypeConfig, openraft::errors::ClientWriteError<TypeConfig>>,
) -> MemberError {
    match e.forward_to_leader() {
        Some(f) => MemberError::NotLeader(f.leader_node.clone()),
        None => MemberError::Refused(e.to_string()),
    }
}

/// Membership changes run one at a time on this member, so a `remove` can never land between a
/// `set_addresses` check and its change (openraft's SetNodes would re-add the removed id).
static MEMBERSHIP: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Changes run on the leader; anywhere else, the answer names it (409 over HTTP).
fn ensure_leader(raft: &TalaanRaft) -> Result<Status, MemberError> {
    let st = status(raft);
    match st.leader {
        Some(l) if l == st.id => Ok(st),
        Some(l) => Err(MemberError::NotLeader(st.members.get(&l).cloned())),
        None => Err(MemberError::NotLeader(None)),
    }
}

/// `scheme://host[:port][/path]` with one of `schemes` and a host.
fn url_ok(u: &str, schemes: &[&str]) -> bool {
    schemes.iter().any(|s| {
        u.strip_prefix(s)
            .and_then(|r| r.strip_prefix("://"))
            .is_some_and(|rest| {
                let host = rest.split('/').next().unwrap_or("");
                !host.is_empty() && !host.contains(char::is_whitespace)
            })
    })
}

/// `https_only`: in certificate mode a raft URL must be `https://` (a `local://` test URL or a plain
/// `http://` one is refused). Otherwise `http` and `local` are accepted too.
pub(crate) fn check_member(m: &Member, https_only: bool) -> Result<(), MemberError> {
    let bad = |what: &str, u: &str| {
        Err(MemberError::Refused(format!(
            "{what} {u:?} is not a valid URL"
        )))
    };
    // local:// is the in-process test network (`local::LocalNetwork`).
    let schemes: &[&str] = if https_only {
        &["https"]
    } else {
        &["http", "https", "local"]
    };
    if !url_ok(&m.raft_url, schemes) {
        return bad("raft_url", &m.raft_url);
    }
    if !url_ok(&m.ldap_url, &["ldap", "ldaps"]) {
        return bad("ldap_url", &m.ldap_url);
    }
    if !m.api_url.is_empty() && !url_ok(&m.api_url, &["http", "https"]) {
        return bad("api_url", &m.api_url);
    }
    Ok(())
}

/// Add a member: it first copies the directory as a learner (this waits until it has caught
/// up), then, when `voter`, it becomes a voter. A non-voter is a read replica that never votes.
/// A removed id is refused for good, and so is a joiner whose release is unknown or too old.
/// Run on the leader.
pub async fn add_member(
    raft: &TalaanRaft,
    access: &Access,
    id: u64,
    member: Member,
    voter: bool,
) -> Result<Status, MemberError> {
    check_member(&member, access.https_only())?;
    if let Some(pin) = &member.spki {
        check_spki(pin)?;
    }
    let _one = MEMBERSHIP.lock().await;
    let now = ensure_leader(raft)?;
    read_barrier(raft).await?;
    if access.is_revoked(id) || access.is_removed(id) {
        return Err(MemberError::Refused(format!(
            "member {id} was removed from the cluster; use a new id"
        )));
    }
    if !access.release_ok([id]) {
        return Err(MemberError::Refused(format!(
            "member {id} reports no release, or one older than certificates allow; upgrade it first"
        )));
    }
    // A joiner that cannot keep the cut history (no compactor) would diverge from the cluster.
    if access.has_cut() && !access.compaction_ok([id]) {
        return Err(MemberError::Refused(format!(
            "member {id} has no compactor (or reports none), and this cluster's history is cut; \
             start it with Cluster::with_compactor first"
        )));
    }
    if now.members.get(&id).is_some_and(|m| *m != member) {
        return Err(MemberError::Refused(format!(
            "member {id} already exists with other addresses; remove it first"
        )));
    }
    // Checked after the release and compaction gates, so those refusals keep their order.
    if member.spki.is_none() && access.certificate_only() {
        return Err(MemberError::Refused(format!(
            "member {id} needs its certificate's key pin (spki) in a certificate cluster"
        )));
    }
    raft.add_learner(id, member, true)
        .await
        .map_err(member_err)?;
    if voter {
        let ids = std::collections::BTreeSet::from([id]);
        raft.change_membership(openraft::ChangeMembers::AddVoterIds(ids), false)
            .await
            .map_err(member_err)?;
    }
    Ok(status(raft))
}

/// Read barrier: the removed and revoked sets are applied state, and a new leader may not have
/// applied a removal it has committed yet. ReadIndex waits until this node has applied its commit index.
/// Bounded (as a write is, 10s): the MEMBERSHIP lock is held across this wait.
async fn read_barrier(raft: &TalaanRaft) -> Result<(), MemberError> {
    let barrier = raft.ensure_linearizable(openraft::raft::ReadPolicy::ReadIndex);
    barrier_outcome(barrier, std::time::Duration::from_secs(10)).await
}

/// The outcome of a read barrier bounded by `bound`. Leadership lost during it is a `NotLeader` (409),
/// as a write's is, so the caller retries on the new leader. A timeout stays a refusal: it does not
/// show that leadership changed.
async fn barrier_outcome<T, F>(barrier: F, bound: std::time::Duration) -> Result<(), MemberError>
where
    F: std::future::Future<
            Output = Result<
                T,
                openraft::errors::RaftError<
                    TypeConfig,
                    openraft::errors::LinearizableReadError<TypeConfig>,
                >,
            >,
        >,
{
    match tokio::time::timeout(bound, barrier).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => match e.forward_to_leader() {
            Some(f) => Err(MemberError::NotLeader(f.leader_node.clone())),
            None => Err(MemberError::Refused(format!("no linearizable read: {e}"))),
        },
        Err(_) => Err(MemberError::Refused(
            "the leader has not applied its commit index in time; retry".into(),
        )),
    }
}

/// A member's SPKI pin must be `sha256/<base64 of 32 bytes>`, the form `tls::spki_pin` returns.
pub fn check_spki(pin: &str) -> Result<(), MemberError> {
    use base64::Engine;
    let ok = pin
        .strip_prefix("sha256/")
        .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
        .is_some_and(|d| d.len() == 32);
    if ok {
        Ok(())
    } else {
        Err(MemberError::Refused(
            "the member's key pin must be sha256/<base64 of 32 bytes> (the SPKI digest of its certificate)".into(),
        ))
    }
}

/// Revoke member `id`: from the moment this commits, every member refuses its traffic.
/// Refused while a membership change is pending on the committed config, or while the version gate
/// does not pass. Idempotent. Run on the leader.
pub async fn revoke_member(
    raft: &TalaanRaft,
    access: &Access,
    id: u64,
) -> Result<Status, MemberError> {
    let _one = MEMBERSHIP.lock().await;
    let now = ensure_leader(raft)?;
    let (effective, committed) = {
        let m = raft.metrics();
        let m = m.borrow_watched();
        (
            m.membership_config.clone(),
            m.committed_membership_config.clone(),
        )
    };
    // An uncommitted membership entry can still be rolled back by a leader change; the gate must
    // not be judged on it.
    if effective != committed {
        return Err(MemberError::Refused(
            "a membership change is not committed yet; the Revoke waits for it".into(),
        ));
    }
    if access.is_revoked(id) {
        return Ok(now);
    }
    if !access.release_ok(committed.membership().nodes().map(|(n, _)| *n)) {
        return Err(MemberError::Refused(
            "the version gate does not pass: a member's release is unknown or older than certificates allow".into(),
        ));
    }
    raft.client_write(Entry::Revoke(Revoke { revoke: id }))
        .await
        .map_err(member_err)?;
    Ok(status(raft))
}

/// Give an existing member new addresses, e.g. Raft moving to its own port. Only for the SAME
/// member (same data, same id) reachable at a new address: pointing an id at another machine
/// can elect two leaders. Serve Raft on the old and the new address until every member has
/// been moved. Run on the leader.
pub async fn set_addresses(
    raft: &TalaanRaft,
    access: &Access,
    id: u64,
    member: Member,
) -> Result<Status, MemberError> {
    check_member(&member, access.https_only())?;
    let _one = MEMBERSHIP.lock().await;
    let now = ensure_leader(raft)?;
    let Some(cur) = now.members.get(&id) else {
        return Err(MemberError::Refused(format!("no member {id}")));
    };
    // The bound key changes only through rebind_member.
    if member.spki != cur.spki {
        return Err(MemberError::Refused(format!(
            "member {id}'s key pin changes only through rebind_member"
        )));
    }
    put_node(raft, id, member, now.voters.contains(&id)).await
}

/// Rebind member `id` to the key pin `spki` (the SPKI digest of its renewed certificate): the way a
/// legitimate key change takes effect. Refused for a removed or revoked id, which never comes back.
/// The authority is the cluster secret, as for every membership route; every member holds it. The old
/// key is refused once this change applies on each member.
pub async fn rebind_member(
    raft: &TalaanRaft,
    access: &Access,
    id: u64,
    spki: String,
) -> Result<Status, MemberError> {
    check_spki(&spki)?;
    let _one = MEMBERSHIP.lock().await;
    let now = ensure_leader(raft)?;
    read_barrier(raft).await?;
    if access.is_revoked(id) || access.is_removed(id) {
        return Err(MemberError::Refused(format!(
            "member {id} was removed or revoked; a rebind cannot bring it back"
        )));
    }
    let Some(cur) = now.members.get(&id) else {
        return Err(MemberError::Refused(format!("no member {id}")));
    };
    let member = Member {
        spki: Some(spki),
        ..cur.clone()
    };
    put_node(raft, id, member, now.voters.contains(&id)).await
}

/// Commit a new record for member `id`, and undo it if the member came back as a learner (it was removed
/// meanwhile by another leader). Callers hold MEMBERSHIP.
async fn put_node(
    raft: &TalaanRaft,
    id: u64,
    member: Member,
    was_voter: bool,
) -> Result<Status, MemberError> {
    raft.change_membership(
        openraft::ChangeMembers::SetNodes(std::collections::BTreeMap::from([(id, member)])),
        false,
    )
    .await
    .map_err(member_err)?;
    let after = status(raft);
    // Guard: a voter that comes back as a mere learner was removed meanwhile (by another leader);
    // SetNodes re-added it. Undo that: a removed id must never return.
    if was_voter && !after.voters.contains(&id) {
        let _ = raft
            .change_membership(
                openraft::ChangeMembers::RemoveNodes(std::collections::BTreeSet::from([id])),
                false,
            )
            .await;
        return Err(MemberError::Refused(format!(
            "member {id} was removed while its addresses were changed; not re-adding it"
        )));
    }
    Ok(after)
}

/// Remove a member (voter or not). Its data stays on disk; never re-add it under the same id
/// with empty data. Run on the leader.
pub async fn remove_member(raft: &TalaanRaft, id: u64) -> Result<Status, MemberError> {
    let _one = MEMBERSHIP.lock().await;
    let now = ensure_leader(raft)?;
    let ids = std::collections::BTreeSet::from([id]);
    let change = if now.voters.contains(&id) {
        if now.voters.len() == 1 {
            return Err(MemberError::Refused("cannot remove the last voter".into()));
        }
        openraft::ChangeMembers::RemoveVoters(ids)
    } else if now.members.contains_key(&id) {
        openraft::ChangeMembers::RemoveNodes(ids)
    } else {
        return Err(MemberError::Refused(format!("no member {id}")));
    };
    raft.change_membership(change, false)
        .await
        .map_err(member_err)?;
    Ok(status(raft))
}

fn leader(raft: &TalaanRaft) -> Option<(u64, Member)> {
    let m = raft.metrics();
    let m = m.borrow_watched();
    let id = m.current_leader?;
    let node = m
        .membership_config
        .nodes()
        .find(|(n, _)| **n == id)?
        .1
        .clone();
    Some((id, node))
}

struct RaftConsensus(Arc<Shared>);

impl RaftConsensus {
    fn raft(&self) -> Result<&TalaanRaft, DirError> {
        self.0
            .raft
            .get()
            .ok_or_else(|| DirError::Unavailable("cluster not started".into()))
    }
}

fn not_leader(leader: Option<Member>) -> DirError {
    match leader {
        Some(m) => DirError::Referral(m.ldap_url),
        None => DirError::Unavailable("no cluster leader elected yet".into()),
    }
}

impl Consensus for RaftConsensus {
    fn writable(&self) -> Result<(), DirError> {
        let raft = self.raft()?;
        let (is_me, ready) = {
            let m = raft.metrics();
            let m = m.borrow_watched();
            let is_me = m.current_leader == Some(self.0.id);
            // A new leader validates against its own state, so it waits until it has applied
            // an entry of its own term (the blank entry it writes on election).
            let ready = m
                .last_applied
                .as_ref()
                .is_some_and(|a| a.committed_leader_id().term == m.current_term);
            (is_me, ready)
        };
        match (is_me, ready) {
            (true, true) => Ok(()),
            (true, false) => Err(DirError::Unavailable("new leader is catching up".into())),
            (false, _) => Err(not_leader(leader(raft).map(|(_, m)| m))),
        }
    }

    fn propose(&self, batch: Vec<PendingEvent>) -> Result<Vec<DirectoryEvent>, DirError> {
        let raft = self.raft()?.clone();
        let rt = self
            .0
            .rt
            .get()
            .ok_or_else(|| DirError::Unavailable("cluster not started".into()))?;
        let timeout = self.0.write_timeout;
        // Called on a blocking thread (Directory writes run there), so block_on is allowed.
        let r = rt.block_on(async move {
            tokio::time::timeout(timeout, raft.client_write(Entry::Events(Batch(batch)))).await
        });
        match r {
            Ok(Ok(resp)) => Ok(resp.data),
            Ok(Err(e)) => match e.forward_to_leader() {
                Some(f) => Err(not_leader(f.leader_node.clone())),
                None => Err(DirError::Unavailable(e.to_string())),
            },
            Err(_) => Err(DirError::Unavailable(
                "no majority confirmed the write in time; it may still be applied".into(),
            )),
        }
    }
}

#[cfg(test)]
mod barrier_tests {
    use super::*;
    use openraft::errors::{ForwardToLeader, LinearizableReadError, RaftError};

    type Barrier = Result<(), RaftError<TypeConfig, LinearizableReadError<TypeConfig>>>;

    fn member(id: u64) -> Member {
        Member {
            raft_url: format!("local://{id}"),
            ldap_url: format!("ldap://n{id}:389"),
            api_url: String::new(),
            spki: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn leadership_lost_during_the_barrier_is_not_leader() {
        let lost: Barrier = Err(RaftError::APIError(LinearizableReadError::ForwardToLeader(
            ForwardToLeader::new(2, member(2)),
        )));
        let got = barrier_outcome(async { lost }, Duration::from_secs(10)).await;
        assert_eq!(got, Err(MemberError::NotLeader(Some(member(2)))));
    }

    #[tokio::test(start_paused = true)]
    async fn an_unknown_leader_during_the_barrier_is_not_leader_without_a_hint() {
        let lost: Barrier = Err(RaftError::APIError(LinearizableReadError::ForwardToLeader(
            ForwardToLeader::empty(),
        )));
        let got = barrier_outcome(async { lost }, Duration::from_secs(10)).await;
        assert_eq!(got, Err(MemberError::NotLeader(None)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_lost_quorum_during_the_barrier_is_refused() {
        let quorum: Barrier = Err(RaftError::APIError(LinearizableReadError::QuorumNotEnough(
            openraft::errors::QuorumNotEnough {
                cluster: "{1, 2, 3}".into(),
                got: [1].into(),
            },
        )));
        let got = barrier_outcome(async { quorum }, Duration::from_secs(10)).await;
        assert!(
            matches!(&got, Err(MemberError::Refused(m)) if m.starts_with("no linearizable read")),
            "{got:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_barrier_that_never_settles_is_refused_at_the_bound() {
        // Paused time: the 10 s bound elapses at once, so no real sleep is needed.
        let started = tokio::time::Instant::now();
        let got = barrier_outcome(std::future::pending::<Barrier>(), Duration::from_secs(10)).await;
        assert_eq!(started.elapsed(), Duration::from_secs(10));
        assert!(
            matches!(&got, Err(MemberError::Refused(m)) if m.contains("in time")),
            "{got:?}"
        );
    }
}

#[cfg(test)]
mod spki_format_tests {
    use super::Member;

    /// A record written before the binding existed has no `spki` key, and an unbound record writes none,
    /// so older members read and write it exactly as before.
    #[test]
    fn an_unbound_member_keeps_the_old_wire_shape() {
        let old = r#"{"raft_url":"https://a","ldap_url":"ldap://a","api_url":"http://a"}"#;
        let m: Member = serde_json::from_str(old).unwrap();
        assert_eq!(m.spki, None);
        assert_eq!(serde_json::to_string(&m).unwrap(), old);
    }

    /// The v0.6.0 `Member` shape, which talaan 0.7.2 builds against: no `spki`, no `deny_unknown_fields`.
    #[derive(serde::Deserialize)]
    struct ReleasedMember {
        raft_url: String,
        ldap_url: String,
        api_url: String,
    }

    /// An earlier release reads a bound record and ignores the pin (it does not reject the record).
    #[test]
    fn an_earlier_release_ignores_the_pin() {
        let bound = r#"{"raft_url":"https://a","ldap_url":"ldap://a","api_url":"http://a","spki":"sha256/AAAA"}"#;
        let old: ReleasedMember = serde_json::from_str(bound).unwrap();
        assert_eq!(
            (old.raft_url.as_str(), old.api_url.as_str()),
            ("https://a", "http://a")
        );
        assert_eq!(old.ldap_url, "ldap://a");
    }

    #[test]
    fn a_bound_member_round_trips_its_pin() {
        let bound = r#"{"raft_url":"https://a","ldap_url":"ldap://a","api_url":"http://a","spki":"sha256/AAAA"}"#;
        let m: Member = serde_json::from_str(bound).unwrap();
        assert_eq!(m.spki.as_deref(), Some("sha256/AAAA"));
        assert_eq!(serde_json::to_string(&m).unwrap(), bound);
    }
}

#[cfg(test)]
mod bucket_tests {
    use super::LATENCY_BUCKETS_SECONDS as B;

    #[test]
    fn buckets_span_1ms_to_60s_with_the_gate_thresholds_as_edges() {
        assert_eq!(B[0], 0.001);
        assert_eq!(B[B.len() - 1], 60.0);
        assert!(B.windows(2).all(|w| w[0] < w[1]), "strictly increasing");
        for edge in [0.05, 1.0, 5.0, 10.0] {
            assert!(B.contains(&edge), "{edge} is an edge");
        }
    }
}
