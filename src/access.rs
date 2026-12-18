//! What a member refuses, and what the version gate reads.
//!
//! One [`Access`] per member is shared by the state machine (which writes it as Revokes apply), the
//! two HTTP routers (inbound), the outbound network wrapper and the membership functions. Every path
//! reads the same revoked set, so no path can skip it.

use crate::TypeConfig;
use crate::tls::PeerIdentity;
use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};
use openraft::alias::{SnapshotOf, StoredMembershipOf, VoteOf};
use openraft::errors::{RPCError, ReplicationClosed, StreamingError, Unreachable};
use openraft::network::{Backoff, RPCOption, v2::RaftNetworkV2};
use openraft::raft::{
    AppendEntriesRequest, AppendResult, SnapshotResponse, VoteRequest, VoteResponse,
};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io::Cursor;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::Instant;

/// How long a polled release counts as known. An older reading counts as unknown (fail closed).
pub const RELEASE_MAX_AGE: Duration = Duration::from_secs(30);

/// Shared state of one member: the revoked ids and what the version gate knows.
pub struct Access {
    id: u64,
    /// This member's release, and the first release that may take part in certificates. Unset
    /// means the gate fails closed: no Revoke and no format-2 snapshot.
    release: OnceLock<Release>,
    revoked: RwLock<BTreeSet<u64>>,
    /// Members a committed membership change dropped (not revoked). Refused on Raft routes in the
    /// certificate modes. Persisted in `Applied` and carried by snapshots.
    removed: RwLock<BTreeSet<u64>>,
    /// Polled `release` of each other member, with when it was read.
    seen: Mutex<BTreeMap<u64, (Instant, Option<String>)>>,
    /// Whether this member runs a compactor (`Cluster::with_compactor`). A member without one must
    /// never take a Compact entry, so a compaction waits until every member reports one.
    compacts: AtomicBool,
    /// Whether this member's history was ever cut (a Compact applied, or a snapshot with a cut
    /// installed). Once it was, a joiner without a compactor would keep history the cluster removed.
    cut: AtomicBool,
    /// Polled compaction capability of each other member, with when it was read.
    seen_compacts: Mutex<BTreeMap<u64, (Instant, bool)>>,
    /// What each other member last answered when it was reached: its release (None: it gave none)
    /// and whether it had a compactor. A poll that cannot reach the member leaves it alone (see
    /// `routine_compaction_ok`). A reached member whose compactor probe failed is recorded as no
    /// compactor. It is in memory and every member polls (talaan every 10 s), so a new leader usually
    /// has answers already. A member that just restarted has none: if it leads while a member it never
    /// reached is down, routine builds after a cut or Revoke wait until that member answers. Accepted
    /// risk: a member downgraded below the minimum release while it was down keeps its last positive
    /// answer until the next poll. Policy: downgrading a member is supported only before a compaction
    /// cut.
    answered: Mutex<BTreeMap<u64, (Option<String>, bool)>>,
    /// The member's compactor, when it has one: `scanned` reads the store's scan point through it.
    scan: OnceLock<Arc<dyn crate::Compactor>>,
    /// Set in certificate mode: member raft URLs must be https.
    https_only: AtomicBool,
    /// Admissions by id alone (see `key_matches`).
    unbound: std::sync::atomic::AtomicU64,
    /// Ids already warned about as unbound (one log line per id per process).
    unbound_warned: Mutex<BTreeSet<u64>>,
    /// Set by the routers in `Certificate` mode (not `Either`): the certificate is the only credential.
    certificate: AtomicBool,
    /// Whether a membership has been committed here (false for an uninitialized member). Written where a
    /// membership entry applies, a snapshot installs, or the store opens.
    committed: AtomicBool,
    /// The ids a certificate may name before a membership is committed (see `Cluster::admit_before_membership`).
    admit: RwLock<BTreeSet<u64>>,
    /// This member's raft, set by `Cluster::start`; forward reads its effective membership through it.
    raft: OnceLock<crate::TalaanRaft>,
}

struct Release {
    own: String,
    min: String,
}

impl Access {
    pub(crate) fn new(id: u64) -> Self {
        Self {
            id,
            release: OnceLock::new(),
            revoked: RwLock::new(BTreeSet::new()),
            removed: RwLock::new(BTreeSet::new()),
            seen: Mutex::new(BTreeMap::new()),
            compacts: AtomicBool::new(false),
            cut: AtomicBool::new(false),
            seen_compacts: Mutex::new(BTreeMap::new()),
            answered: Mutex::new(BTreeMap::new()),
            https_only: AtomicBool::new(false),
            unbound: std::sync::atomic::AtomicU64::new(0),
            unbound_warned: Mutex::default(),
            certificate: AtomicBool::new(false),
            scan: OnceLock::new(),
            committed: AtomicBool::new(false),
            admit: RwLock::new(BTreeSet::new()),
            raft: OnceLock::new(),
        }
    }

    /// The ids a certificate may name before this member has a committed membership.
    pub(crate) fn set_admit(&self, ids: impl IntoIterator<Item = u64>) {
        *self.admit.write().unwrap() = ids.into_iter().collect();
    }

    /// Record the committed membership. A membership with no log id is none (an uninitialized member).
    pub(crate) fn set_committed(&self, m: &StoredMembershipOf<TypeConfig>) {
        self.committed.store(m.log_id().is_some(), Ordering::SeqCst);
    }

    /// Whether a verified certificate that names member `id` may send a Raft message (the certificate
    /// modes; the message's sender must still be `id`). Once a membership is committed, any certificate is
    /// admitted: a node's own view of membership can lag, so it is not an allow-list. Before that, only an
    /// id this member was given (fail closed: unset means none). A revoked or removed id is refused before this.
    pub fn admits(&self, id: u64) -> bool {
        if self.is_removed(id) {
            return false;
        }
        self.committed.load(Ordering::SeqCst) || self.admit.read().unwrap().contains(&id)
    }

    /// Whether a forwarded write from a certificate that names member `id` is admitted: `id` must be in
    /// this member's latest membership in its log, openraft's effective membership
    /// (`RaftMetrics::membership_config`, which includes entries not yet committed). With no membership in
    /// the log, only an id this member was given.
    pub fn admits_forward(&self, id: u64) -> bool {
        if self.is_removed(id) {
            return false;
        }
        let effective = self.raft.get().and_then(|raft| {
            let m = raft.metrics();
            let m = openraft::rt::WatchReceiver::borrow_watched(&m);
            let eff = m.membership_config.clone();
            eff.log_id()
                .is_some()
                .then(|| eff.membership().nodes().any(|(n, _)| *n == id))
        });
        effective.unwrap_or_else(|| self.admit.read().unwrap().contains(&id))
    }

    /// Whether a verified certificate for member `id` whose key has SPKI digest `spki` matches the record
    /// this member holds for `id`. It reads the effective membership, as `admits_forward` does. A record
    /// with no `spki` (written before the binding, or in a cluster without certificates), and an id with
    /// no record yet (before the first membership), is admitted by id alone and counted in
    /// [`Access::unbound_admissions`].
    pub fn key_matches(&self, id: u64, spki: &[u8; 32]) -> bool {
        // No raft handle yet: no membership is known. In Certificate mode that refuses; no Raft route
        // is served before `Cluster::start` sets the handle.
        if self.raft.get().is_none() {
            return !self.certificate_only();
        }
        let record = self.raft.get().and_then(|raft| {
            let m = raft.metrics();
            let m = openraft::rt::WatchReceiver::borrow_watched(&m);
            let eff = m.membership_config.clone();
            eff.log_id()
                .is_some()
                .then(|| eff.membership().get_node(&id).cloned())
        });
        match record.flatten().and_then(|m| m.spki) {
            Some(pin) => pin == crate::tls::spki_pin_of(spki),
            None => {
                self.unbound.fetch_add(1, Ordering::Relaxed);
                if self.unbound_warned.lock().unwrap().insert(id) {
                    tracing::warn!(
                        member = id,
                        "member {id} admitted without a bound key; rebind it (PUT /raft/members/{id}/spki)"
                    );
                }
                true
            }
        }
    }

    /// Certificate admissions this member made without a bound key (see [`Access::key_matches`]). One
    /// warning per id is logged as well.
    pub fn unbound_admissions(&self) -> u64 {
        self.unbound.load(Ordering::Relaxed)
    }

    /// Whether the routers run in `Certificate` mode, where the certificate is the only credential.
    pub fn certificate_only(&self) -> bool {
        self.certificate.load(Ordering::SeqCst)
    }

    /// Mark this member as running in `Certificate` mode (set by the routers).
    pub(crate) fn require_certificate(&self) {
        self.certificate.store(true, Ordering::SeqCst);
    }

    /// Give this access the raft handle, so `admits_forward` reads the effective membership (`Cluster::start`).
    pub(crate) fn set_raft(&self, raft: crate::TalaanRaft) {
        let _ = self.raft.set(raft);
    }

    /// Give this access the store's scan point (set once, when the member opens its store).
    pub(crate) fn set_scan(&self, k: Arc<dyn crate::Compactor>) {
        let _ = self.scan.set(k);
    }

    /// The store's scan point: 0 when the member has never cut its history.
    pub(crate) fn scanned(&self) -> u64 {
        self.scan
            .get()
            .and_then(|k| k.compacted_scanned().ok())
            .unwrap_or(0)
    }

    /// Record that this member runs a compactor.
    pub(crate) fn set_compacts(&self) {
        self.compacts.store(true, Ordering::SeqCst);
    }

    /// Record that this member's history was cut.
    pub(crate) fn set_cut(&self) {
        self.cut.store(true, Ordering::SeqCst);
    }

    /// Whether this member's history was ever cut (see the field).
    pub fn has_cut(&self) -> bool {
        self.cut.load(Ordering::SeqCst)
    }

    /// Whether this member runs a compactor.
    pub fn compacts(&self) -> bool {
        self.compacts.load(Ordering::SeqCst)
    }

    /// Record whether `id` reported a compactor (`false` when it could not be asked).
    pub fn observe_compacts(&self, id: u64, compacts: bool) {
        self.seen_compacts
            .lock()
            .unwrap()
            .insert(id, (Instant::now(), compacts));
    }

    /// Whether member raft URLs must be `https://` (certificate mode). Membership changes refuse others.
    pub fn https_only(&self) -> bool {
        self.https_only.load(Ordering::SeqCst)
    }

    /// Require `https://` raft URLs from now on. Set by `http::router_with_auth` in any mode but secret.
    pub(crate) fn require_https(&self) {
        self.https_only.store(true, Ordering::SeqCst);
    }

    /// Set this member's release and the minimum release for the gate. Only the first call counts.
    pub(crate) fn set_release(&self, own: &str, min: &str) {
        let _ = self.release.set(Release {
            own: own.to_string(),
            min: min.to_string(),
        });
    }

    /// The release this member reports in `/raft/status`, when one was set.
    pub fn own_release(&self) -> Option<&str> {
        self.release.get().map(|r| r.own.as_str())
    }

    /// Whether `id` was removed by a committed Revoke.
    pub fn is_revoked(&self, id: u64) -> bool {
        self.revoked.read().unwrap().contains(&id)
    }

    /// The revoked ids, in order.
    pub fn revoked(&self) -> BTreeSet<u64> {
        self.revoked.read().unwrap().clone()
    }

    /// Replace the set with the one from a durable record (on open, or when a snapshot is installed).
    pub(crate) fn replace_revoked(&self, set: BTreeSet<u64>) {
        *self.revoked.write().unwrap() = set;
    }

    pub(crate) fn add_revoked(&self, id: u64) {
        self.revoked.write().unwrap().insert(id);
    }

    /// Whether a committed membership change dropped `id` (it was not revoked).
    pub fn is_removed(&self, id: u64) -> bool {
        self.removed.read().unwrap().contains(&id)
    }

    /// Replace the removed set with the one from a durable record (on open, or when a snapshot is installed).
    pub(crate) fn replace_removed(&self, set: BTreeSet<u64>) {
        *self.removed.write().unwrap() = set;
    }

    pub(crate) fn add_removed(&self, ids: impl IntoIterator<Item = u64>) {
        self.removed.write().unwrap().extend(ids);
    }

    /// Record the `release` a member reported in its status (`None`: it reported none, so it is old).
    pub fn observe_release(&self, id: u64, release: Option<String>) {
        self.seen
            .lock()
            .unwrap()
            .insert(id, (Instant::now(), release));
    }

    /// Whether a compaction may be proposed: every member in `ids` runs the minimum release and has a
    /// compactor. A member without one would keep history the others cut, so it blocks the cut.
    pub(crate) fn compaction_ok(&self, ids: impl IntoIterator<Item = u64>) -> bool {
        let ids: Vec<u64> = ids.into_iter().collect();
        if !self.release_ok(ids.iter().copied()) {
            return false;
        }
        let now = Instant::now();
        let seen = self.seen_compacts.lock().unwrap();
        ids.into_iter().all(|id| {
            if id == self.id {
                return self.compacts.load(Ordering::SeqCst);
            }
            seen.get(&id)
                .is_some_and(|(at, c)| *c && now.duration_since(*at) <= RELEASE_MAX_AGE)
        })
    }

    /// Record what member `id` answered when it was reached (see `answered`).
    pub fn observe_answer(&self, id: u64, release: Option<String>, compacts: bool) {
        self.answered
            .lock()
            .unwrap()
            .insert(id, (release, compacts));
    }

    /// Record one poll of member `id`: its release and compactor probe, `Err` when it was not reached.
    /// A reached member's release replaces the last answer. A release without a compactor probe
    /// counts as no compactor (fail closed). An unreached member keeps its last answer.
    pub(crate) fn observe_poll(
        &self,
        id: u64,
        release: Result<Option<String>, ()>,
        compacts: Result<bool, ()>,
    ) {
        if let Ok(r) = &release {
            self.observe_answer(id, r.clone(), compacts.unwrap_or(false));
        }
        self.observe_release(id, release.ok().flatten());
        self.observe_compacts(id, compacts.unwrap_or(false));
    }

    /// The gate for a routine (policy) snapshot build once history was cut (`compaction_ok`'s rule
    /// without the freshness limit). A member that cannot be reached counts by its last answer, so
    /// one down member does not stop purging. A member that never answered still fails, and so does
    /// one whose last answer was old (a reached member's answer always replaces the last one).
    pub(crate) fn routine_compaction_ok(&self, ids: impl IntoIterator<Item = u64>) -> bool {
        self.last_answer_ok(ids, true)
    }

    /// `routine_compaction_ok` for a build that needs only the release (a Revoke, no cut).
    pub(crate) fn routine_release_ok(&self, ids: impl IntoIterator<Item = u64>) -> bool {
        self.last_answer_ok(ids, false)
    }

    fn last_answer_ok(&self, ids: impl IntoIterator<Item = u64>, need_compactor: bool) -> bool {
        let Some(rel) = self.release.get() else {
            return false;
        };
        let answered = self.answered.lock().unwrap();
        let at_min = |r: Option<&str>| r.is_some_and(|r| at_least(r, &rel.min));
        ids.into_iter().all(|id| {
            if id == self.id {
                return at_min(Some(&rel.own)) && (!need_compactor || self.compacts());
            }
            answered
                .get(&id)
                .is_some_and(|(r, c)| at_min(r.as_deref()) && (!need_compactor || *c))
        })
    }

    /// Whether every member in `ids` is known to run the minimum release or later. A member's
    /// reading is known only for [`RELEASE_MAX_AGE`]; this member's own release is always current.
    pub(crate) fn release_ok(&self, ids: impl IntoIterator<Item = u64>) -> bool {
        let Some(rel) = self.release.get() else {
            return false;
        };
        let now = Instant::now();
        let seen = self.seen.lock().unwrap();
        ids.into_iter().all(|id| {
            let release = if id == self.id {
                Some(rel.own.as_str())
            } else {
                seen.get(&id)
                    .filter(|(at, _)| now.duration_since(*at) <= RELEASE_MAX_AGE)
                    .and_then(|(_, r)| r.as_deref())
            };
            release.is_some_and(|r| at_least(r, &rel.min))
        })
    }
}

/// `a >= b` for dotted `major.minor.patch` numbers. Anything else is not at least anything: fail closed.
fn at_least(a: &str, b: &str) -> bool {
    match (parse_release(a), parse_release(b)) {
        (Some(a), Some(b)) => a >= b,
        _ => false,
    }
}

fn parse_release(s: &str) -> Option<(u64, u64, u64)> {
    let mut it = s.split('.').map(|p| p.parse::<u64>().ok());
    let t = (it.next()??, it.next()??, it.next()??);
    it.next().is_none().then_some(t)
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        // A clock that cannot be read must not make an expired identity look valid.
        .map_or(i64::MAX, |d| d.as_secs() as i64)
}

/// Inbound: a request on a TLS listener carries its client's identity (see `tls::peer_identity`).
/// An expired identity gets 401, so the member reconnects; a revoked one gets 403. Runs before any
/// body is read or handler runs. A request without an identity (plain HTTP) is not checked here.
pub(crate) async fn refuse_revoked(
    State(access): State<Arc<Access>>,
    req: Request,
    next: Next,
) -> Response {
    if let Some(peer) = req.extensions().get::<PeerIdentity>() {
        if peer.not_after <= unix_now() {
            return (StatusCode::UNAUTHORIZED, "client certificate has expired").into_response();
        }
        if access.is_revoked(peer.id) {
            return (StatusCode::FORBIDDEN, "member was removed from the cluster").into_response();
        }
    }
    next.run(req).await
}

/// Outbound: a send to a revoked member is refused before it leaves. Wraps the network
/// that `Cluster::start` receives, so every network is covered.
pub(crate) struct Guard<N> {
    pub(crate) inner: N,
    pub(crate) access: Arc<Access>,
}

impl<N> openraft::network::RaftNetworkFactory<TypeConfig> for Guard<N>
where
    N: openraft::network::RaftNetworkFactory<TypeConfig>,
    N::Network: RaftNetworkV2<TypeConfig, SnapshotData = Cursor<Vec<u8>>>,
{
    type Network = Guarded<N::Network>;

    async fn new_client(&mut self, target: u64, node: &crate::Member) -> Self::Network {
        Guarded {
            inner: self.inner.new_client(target, node).await,
            target,
            access: self.access.clone(),
        }
    }
}

/// One connection to a member, refused while that member is revoked.
pub(crate) struct Guarded<C> {
    inner: C,
    target: u64,
    access: Arc<Access>,
}

/// The reason a send to a revoked member was refused.
#[derive(Debug)]
struct Removed(u64);

impl std::fmt::Display for Removed {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "member {} was removed from the cluster; not sending to it",
            self.0
        )
    }
}

impl std::error::Error for Removed {}

impl<C> Guarded<C> {
    fn refused(&self) -> Option<Unreachable<TypeConfig>> {
        self.access
            .is_revoked(self.target)
            .then(|| Unreachable::new(&Removed(self.target)))
    }
}

impl<C> RaftNetworkV2<TypeConfig> for Guarded<C>
where
    C: RaftNetworkV2<TypeConfig, SnapshotData = Cursor<Vec<u8>>>,
{
    type SnapshotData = Cursor<Vec<u8>>;

    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<AppendResult<TypeConfig>, RPCError<TypeConfig>> {
        if let Some(u) = self.refused() {
            return Err(RPCError::Unreachable(u));
        }
        self.inner.append_entries(rpc, option).await
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        if let Some(u) = self.refused() {
            return Err(RPCError::Unreachable(u));
        }
        self.inner.vote(rpc, option).await
    }

    async fn pre_vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        if let Some(u) = self.refused() {
            return Err(RPCError::Unreachable(u));
        }
        self.inner.pre_vote(rpc, option).await
    }

    async fn full_snapshot(
        &mut self,
        vote: VoteOf<TypeConfig>,
        snapshot: SnapshotOf<TypeConfig, Cursor<Vec<u8>>>,
        cancel: impl Future<Output = ReplicationClosed> + Send + 'static,
        option: RPCOption,
    ) -> Result<SnapshotResponse<TypeConfig>, StreamingError<TypeConfig>> {
        if let Some(u) = self.refused() {
            return Err(StreamingError::Unreachable(u));
        }
        self.inner
            .full_snapshot(vote, snapshot, cancel, option)
            .await
    }

    fn backoff(&self) -> Option<Backoff> {
        self.inner.backoff()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admits_forward_refuses_a_removed_id_even_when_it_was_given() {
        // No raft handle: the fallback is the given set. A removed id is refused before that set is read.
        let a = Access::new(1);
        a.set_admit([3, 4]);
        a.add_removed([3]);
        assert!(
            !a.admits_forward(3),
            "a removed id is refused on the forward route"
        );
        assert!(
            a.admits_forward(4),
            "an id that was not removed is still given"
        );
    }

    #[test]
    fn release_numbers_compare_as_versions() {
        assert!(at_least("0.7.0", "0.7.0"));
        assert!(at_least("0.10.0", "0.9.9"));
        assert!(!at_least("0.6.9", "0.7.0"));
        for junk in ["", "0.7", "0.7.0.1", "v0.7.0", "0.7.x"] {
            assert!(
                !at_least(junk, "0.0.1"),
                "{junk:?} must not count as a release"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn routine_builds_count_a_down_member_by_its_last_answer() {
        let a = Access::new(1);
        a.set_release("0.8.0", "0.8.0");
        a.set_compacts();
        assert!(!a.routine_compaction_ok([1, 2]), "never answered");
        a.observe_release(2, Some("0.8.0".into()));
        a.observe_compacts(2, true);
        a.observe_answer(2, Some("0.8.0".into()), true);
        tokio::time::advance(RELEASE_MAX_AGE + Duration::from_secs(1)).await;
        assert!(
            !a.compaction_ok([1, 2]),
            "a Compact still needs a fresh answer"
        );
        assert!(
            a.routine_compaction_ok([1, 2]),
            "the last answer met the bar"
        );
        a.observe_answer(2, None, true);
        assert!(
            !a.routine_release_ok([1, 2]),
            "a reached member that gives no release"
        );
        a.observe_answer(2, Some("0.8.0".into()), false);
        assert!(
            !a.routine_compaction_ok([1, 2]),
            "no compactor in its last answer"
        );
        assert!(
            a.routine_release_ok([1, 2]),
            "a release-only build needs no compactor"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_compaction_probe_records_no_compactor() {
        let a = Access::new(1);
        a.set_release("0.8.0", "0.8.0");
        a.set_compacts();
        a.observe_poll(2, Ok(Some("0.8.0".into())), Ok(true));
        assert!(a.routine_compaction_ok([1, 2]));
        // Member 2 answers its release, but its compaction probe fails.
        a.observe_poll(2, Ok(Some("0.8.0".into())), Err(()));
        assert!(
            !a.routine_compaction_ok([1, 2]),
            "a failed probe is recorded as no compactor, not the stale positive answer"
        );
        assert!(
            a.routine_release_ok([1, 2]),
            "a release-only build still passes on the reached release"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_unreachable_member_is_fresh_negative_and_routine_keeps_its_last_answer() {
        let a = Access::new(1);
        a.set_release("0.8.0", "0.8.0");
        a.set_compacts();
        a.observe_poll(2, Ok(Some("0.8.0".into())), Ok(true));
        assert!(a.release_ok([2]) && a.compaction_ok([1, 2]));
        a.observe_poll(2, Err(()), Err(()));
        assert!(!a.release_ok([2]), "the fresh reading is negative");
        assert!(
            !a.compaction_ok([1, 2]),
            "the fresh compaction gate is negative"
        );
        assert!(
            a.routine_compaction_ok([1, 2]),
            "the routine gate keeps the last answer"
        );
        assert!(a.routine_release_ok([1, 2]));
    }

    #[tokio::test(start_paused = true)]
    async fn gate_fails_closed_unset_missing_and_stale() {
        let a = Access::new(1);
        assert!(!a.release_ok([1]), "unset release fails closed");
        a.set_release("0.7.0", "0.7.0");
        assert!(a.release_ok([1]), "own release is current");
        assert!(!a.release_ok([2]), "a member never polled is unknown");
        a.observe_release(2, None);
        assert!(
            !a.release_ok([2]),
            "a member that reports no release counts as old"
        );
        a.observe_release(2, Some("0.6.0".into()));
        assert!(!a.release_ok([2]), "an older release is refused");
        a.observe_release(2, Some("0.7.0".into()));
        assert!(a.release_ok([1, 2]));
        tokio::time::advance(RELEASE_MAX_AGE + Duration::from_secs(1)).await;
        assert!(
            !a.release_ok([2]),
            "a reading over 30 s old counts as unknown"
        );
        assert!(a.release_ok([1]), "own release does not go stale");
    }

    #[test]
    fn revoked_set_is_replaced_and_extended() {
        let a = Access::new(1);
        assert!(!a.is_revoked(7));
        a.add_revoked(7);
        assert!(a.is_revoked(7));
        a.replace_revoked(BTreeSet::from([3]));
        assert!(!a.is_revoked(7) && a.is_revoked(3));
    }

    #[tokio::test]
    async fn a_send_to_a_revoked_member_never_reaches_the_network() {
        use openraft::raft::VoteRequest;
        use std::sync::atomic::{AtomicUsize, Ordering};

        /// Counts the sends that get through to the real network.
        struct Counting(Arc<AtomicUsize>);

        impl RaftNetworkV2<TypeConfig> for Counting {
            type SnapshotData = Cursor<Vec<u8>>;

            async fn append_entries(
                &mut self,
                _rpc: AppendEntriesRequest<TypeConfig>,
                _option: RPCOption,
            ) -> Result<AppendResult<TypeConfig>, RPCError<TypeConfig>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(RPCError::Unreachable(Unreachable::new(
                    &std::io::Error::other("sent"),
                )))
            }

            async fn vote(
                &mut self,
                _rpc: VoteRequest<TypeConfig>,
                _option: RPCOption,
            ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(RPCError::Unreachable(Unreachable::new(
                    &std::io::Error::other("sent"),
                )))
            }

            async fn pre_vote(
                &mut self,
                _rpc: VoteRequest<TypeConfig>,
                _option: RPCOption,
            ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(RPCError::Unreachable(Unreachable::new(
                    &std::io::Error::other("sent"),
                )))
            }

            async fn full_snapshot(
                &mut self,
                _vote: VoteOf<TypeConfig>,
                _snapshot: SnapshotOf<TypeConfig, Cursor<Vec<u8>>>,
                _cancel: impl Future<Output = ReplicationClosed> + Send + 'static,
                _option: RPCOption,
            ) -> Result<SnapshotResponse<TypeConfig>, StreamingError<TypeConfig>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(StreamingError::Unreachable(Unreachable::new(
                    &std::io::Error::other("sent"),
                )))
            }
        }

        let access = Arc::new(Access::new(1));
        let sent = Arc::new(AtomicUsize::new(0));
        let mut to_7 = Guarded {
            inner: Counting(sent.clone()),
            target: 7,
            access: access.clone(),
        };
        let opt = || RPCOption::new(Duration::from_millis(100));
        let vote = || VoteRequest::new(openraft::Vote::new(1, 1), None);

        // Before the Revoke the send goes through.
        let _ = to_7.vote(vote(), opt()).await;
        assert_eq!(sent.load(Ordering::SeqCst), 1);

        access.add_revoked(7);
        let refused = to_7.vote(vote(), opt()).await.unwrap_err();
        assert!(matches!(refused, RPCError::Unreachable(_)), "{refused}");
        let append = AppendEntriesRequest {
            vote: openraft::Vote::new(1, 1),
            prev_log_id: None,
            entries: vec![],
            leader_commit: None,
        };
        assert!(matches!(
            to_7.append_entries(append, opt()).await,
            Err(RPCError::Unreachable(_))
        ));
        assert!(matches!(
            to_7.pre_vote(vote(), opt()).await,
            Err(RPCError::Unreachable(_))
        ));
        let snapshot = SnapshotOf::<TypeConfig, Cursor<Vec<u8>>> {
            meta: Default::default(),
            snapshot: Cursor::new(Vec::new()),
        };
        let streamed = to_7
            .full_snapshot(
                openraft::Vote::new(1, 1),
                snapshot,
                std::future::pending(),
                opt(),
            )
            .await;
        assert!(matches!(streamed, Err(StreamingError::Unreachable(_))));
        assert_eq!(
            sent.load(Ordering::SeqCst),
            1,
            "nothing was sent to the revoked member"
        );
    }
}
