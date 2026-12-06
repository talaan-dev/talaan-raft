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

use openraft::Raft;
use openraft::network::v2::RaftNetworkV2;
use openraft::rt::WatchReceiver;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::io::Cursor;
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
/// is a JSON object, which a 0.7.1 member refuses to decode (so it fails loudly, never by skipping).
/// Untagged: the array and object shapes do not overlap.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Entry {
    Events(Batch),
    Revoke(Revoke),
}

/// Remove member `revoke` from the cluster: its traffic is refused from the moment this commits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revoke {
    pub revoke: u64,
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Entry::Events(b) => write!(f, "{b}"),
            Entry::Revoke(r) => write!(f, "revoke member {}", r.revoke),
        }
    }
}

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
            }),
        }
    }

    /// The release this member reports, and the first release that may take part in certificates
    /// (the version gate, design 2.11). Without it the gate fails closed: no Revoke, no format-2
    /// snapshot, and `add_member` refuses every joiner. Call before `start`; only the first call counts.
    pub fn with_release(self, own: &str, min: &str) -> Self {
        self.shared.access.set_release(own, min);
        self
    }

    /// The member's shared access state: the revoked set and the release cache.
    pub fn access(&self) -> Arc<Access> {
        self.shared.access.clone()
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
        let (log, sm) = tokio::task::spawn_blocking(move || store::open(&path, dir, id, access))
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
        Ok(raft)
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
        access.observe_release(*id, fetch_release(client, &m.raft_url).await);
    }
}

/// The `release` a member reports on `GET /raft/release`, or `None` when it reports none or cannot be
/// asked. No credential is sent: the route exposes only the release string.
pub(crate) async fn fetch_release(client: &reqwest::Client, raft_url: &str) -> Option<String> {
    let url = format!("{}/raft/release", raft_url.trim_end_matches('/'));
    let Ok(mut r) = client.get(url).send().await else {
        return None;
    };
    if !r.status().is_success() {
        return None;
    }
    // The answer is one JSON string or null: a peer that sends more is not read past the cap.
    let mut body = Vec::new();
    loop {
        match r.chunk().await {
            Ok(Some(chunk)) if body.len() + chunk.len() <= RELEASE_BODY_MAX => {
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            _ => return None,
        }
    }
    serde_json::from_slice::<Option<String>>(&body)
        .ok()
        .flatten()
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
    let _one = MEMBERSHIP.lock().await;
    let now = ensure_leader(raft)?;
    if access.is_revoked(id) {
        return Err(MemberError::Refused(format!(
            "member {id} was removed from the cluster; use a new id"
        )));
    }
    if !access.release_ok([id]) {
        return Err(MemberError::Refused(format!(
            "member {id} reports no release, or one older than certificates allow; upgrade it first"
        )));
    }
    if now.members.get(&id).is_some_and(|m| *m != member) {
        return Err(MemberError::Refused(format!(
            "member {id} already exists with other addresses; remove it first"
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

/// Revoke member `id` (design 2.7): from the moment this commits, every member refuses its traffic.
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
    // not be judged on it (design 2.11).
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
    if !now.members.contains_key(&id) {
        return Err(MemberError::Refused(format!("no member {id}")));
    }
    let was_voter = now.voters.contains(&id);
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
