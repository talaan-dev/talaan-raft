//! The Raft log (its own redb file) and the state machine (Talaan's `Directory`).

use crate::access::Access;
use crate::{COMPACT_WINDOW, Compactor, Entry, Observer, TypeConfig};
use futures_util::{Stream, TryStreamExt};
use openraft::alias::{EntryOf, LogIdOf, SnapshotMetaOf, SnapshotOf, StoredMembershipOf, VoteOf};
use openraft::entry::RaftEntry;
use openraft::storage::{
    EntryResponder, IOFlushed, LogState, RaftLogReader, RaftLogStorage, RaftSnapshotBuilder,
    RaftStateMachine,
};
use openraft::{EntryPayload, OptionalSend};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::BTreeSet;
use std::fmt::Debug;
use std::io::{self, Cursor};
use std::ops::{Deref, DerefMut, RangeBounds};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use talaan_core::{DirError, Directory, DirectoryEvent};

const LOG: TableDefinition<u64, &[u8]> = TableDefinition::new("log");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

fn ioe(e: impl ToString) -> io::Error {
    io::Error::other(e.to_string())
}

/// Run disk work off the async threads: a stalled fsync there delays heartbeats and makes a
/// healthy leader look dead (the failover test caught this).
async fn off<T: Send + 'static>(
    f: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(f).await.map_err(ioe)?
}

fn get_meta<T: DeserializeOwned>(db: &Database, key: &str) -> io::Result<Option<T>> {
    let tx = db.begin_read().map_err(ioe)?;
    let t = match tx.open_table(META) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(e) => return Err(ioe(e)),
    };
    t.get(key)
        .map_err(ioe)?
        .map(|v| serde_json::from_slice(v.value()).map_err(ioe))
        .transpose()
}

fn put_meta<T: Serialize>(db: &Database, key: &str, v: &T) -> io::Result<()> {
    let tx = db.begin_write().map_err(ioe)?;
    tx.open_table(META)
        .map_err(ioe)?
        .insert(key, serde_json::to_vec(v).map_err(ioe)?.as_slice())
        .map_err(ioe)?;
    tx.commit().map_err(ioe)
}

#[derive(Clone)]
pub struct LogStore {
    db: Arc<Database>,
}

impl RaftLogReader<TypeConfig> for LogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<EntryOf<TypeConfig>>, io::Error> {
        let db = self.db.clone();
        let r = (range.start_bound().cloned(), range.end_bound().cloned());
        off(move || {
            let tx = db.begin_read().map_err(ioe)?;
            let t = match tx.open_table(LOG) {
                Ok(t) => t,
                Err(redb::TableError::TableDoesNotExist(_)) => return Ok(vec![]),
                Err(e) => return Err(ioe(e)),
            };
            t.range(r)
                .map_err(ioe)?
                .map(|r| {
                    let (_, v) = r.map_err(ioe)?;
                    serde_json::from_slice(v.value()).map_err(ioe)
                })
                .collect()
        })
        .await
    }

    async fn read_vote(&mut self) -> Result<Option<VoteOf<TypeConfig>>, io::Error> {
        let db = self.db.clone();
        off(move || get_meta(&db, "vote")).await
    }
}

impl RaftLogStorage<TypeConfig> for LogStore {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<TypeConfig>, io::Error> {
        let me = self.clone();
        off(move || me.log_state()).await
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &VoteOf<TypeConfig>) -> Result<(), io::Error> {
        let (db, vote) = (self.db.clone(), *vote);
        off(move || put_meta(&db, "vote", &vote)).await
    }

    async fn save_committed(&mut self, c: Option<LogIdOf<TypeConfig>>) -> Result<(), io::Error> {
        let db = self.db.clone();
        off(move || put_meta(&db, "committed", &c)).await
    }

    async fn read_committed(&mut self) -> Result<Option<LogIdOf<TypeConfig>>, io::Error> {
        let db = self.db.clone();
        off(move || Ok(get_meta::<Option<LogIdOf<TypeConfig>>>(&db, "committed")?.flatten())).await
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: IOFlushed<TypeConfig>,
    ) -> Result<(), io::Error>
    where
        I: IntoIterator<Item = EntryOf<TypeConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let rows = entries
            .into_iter()
            .map(|e| Ok((e.index(), serde_json::to_vec(&e).map_err(ioe)?)))
            .collect::<io::Result<Vec<_>>>()?;
        let db = self.db.clone();
        off(move || {
            let tx = db.begin_write().map_err(ioe)?;
            {
                let mut t = tx.open_table(LOG).map_err(ioe)?;
                for (i, v) in &rows {
                    t.insert(*i, v.as_slice()).map_err(ioe)?;
                }
            }
            tx.commit().map_err(ioe)
        })
        .await?;
        callback.io_completed(Ok(()));
        Ok(())
    }

    async fn truncate_after(&mut self, last: Option<LogIdOf<TypeConfig>>) -> Result<(), io::Error> {
        let from = last.map_or(0, |l| l.index() + 1);
        let db = self.db.clone();
        off(move || {
            let tx = db.begin_write().map_err(ioe)?;
            tx.open_table(LOG)
                .map_err(ioe)?
                .retain(|k, _| k < from)
                .map_err(ioe)?;
            tx.commit().map_err(ioe)
        })
        .await
    }

    async fn purge(&mut self, log_id: LogIdOf<TypeConfig>) -> Result<(), io::Error> {
        let db = self.db.clone();
        off(move || {
            put_meta(&db, "purged", &log_id)?;
            let upto = log_id.index();
            let tx = db.begin_write().map_err(ioe)?;
            tx.open_table(LOG)
                .map_err(ioe)?
                .retain(|k, _| k > upto)
                .map_err(ioe)?;
            tx.commit().map_err(ioe)
        })
        .await
    }
}

impl LogStore {
    fn log_state(&self) -> io::Result<LogState<TypeConfig>> {
        let purged: Option<LogIdOf<TypeConfig>> = get_meta(&self.db, "purged")?;
        let last = {
            let tx = self.db.begin_read().map_err(ioe)?;
            match tx.open_table(LOG) {
                Ok(t) => match t.last().map_err(ioe)? {
                    Some((_, v)) => {
                        let e: EntryOf<TypeConfig> =
                            serde_json::from_slice(v.value()).map_err(ioe)?;
                        Some(e.log_id())
                    }
                    None => None,
                },
                Err(redb::TableError::TableDoesNotExist(_)) => None,
                Err(e) => return Err(ioe(e)),
            }
        };
        Ok(LogState {
            last_log_id: last.or(purged),
            last_purged_log_id: purged,
        })
    }
}

/// What the directory holds, in Raft terms. Saved after every applied entry.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Applied {
    log_id: Option<LogIdOf<TypeConfig>>,
    membership: StoredMembershipOf<TypeConfig>,
    /// The directory's head seq right after `log_id` was applied.
    head: u64,
    /// Members removed by a committed Revoke. Written with `log_id`, so the two always agree.
    #[serde(default)]
    revoked: BTreeSet<u64>,
    /// Members a committed membership change dropped, not revoked. Written with `log_id` too.
    #[serde(default)]
    removed: BTreeSet<u64>,
}

/// The newest snapshot this member built or installed: its meta, head, revoked set and cut. Its
/// bytes live in the bodies database under `body`, so serving never rebuilds them.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotRecord {
    meta: SnapshotMetaOf<TypeConfig>,
    head: u64,
    #[serde(default)]
    revoked: BTreeSet<u64>,
    /// The cut the snapshot's events were compacted to (0: none, formats 1 and 2).
    #[serde(default)]
    compacted_before: u64,
    /// The key of the bytes in the bodies database (None: no bytes, or a 0.7.1 record).
    #[serde(default)]
    body: Option<u64>,
}

/// Where a 0.7.1 member kept the snapshot bytes (in raft.redb). Removed when a record is stored.
const SNAPSHOT_BODY: &str = "snapshot_body";

/// Snapshot bodies, in their own database file: a body write waits only for other body writes,
/// not for raft.redb's single write transaction, which applies and the log need.
const BODIES: TableDefinition<u64, &[u8]> = TableDefinition::new("bodies");
/// The last body key handed out (`"last"`): keys are never reused, even when the bodies table is empty.
const BODY_KEYS: TableDefinition<&str, u64> = TableDefinition::new("body_keys");
const BODIES_FILE: &str = "snapshots.redb";

/// Written to raft.redb before a snapshot's events go into the directory, removed once
/// `Applied` and the snapshot record say so. If a member stops in between, `recover` finishes the
/// install or drops it, from the directory's head alone (the batch is all or nothing).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Installing {
    meta: SnapshotMetaOf<TypeConfig>,
    /// The directory's head before the install, and what it is once the snapshot is in.
    from_head: u64,
    target_head: u64,
    /// The revoked set the snapshot carries, recorded once the install finishes.
    #[serde(default)]
    revoked: BTreeSet<u64>,
    /// The removed set the snapshot carries (with the local one), recorded once the install finishes.
    #[serde(default)]
    removed: BTreeSet<u64>,
    /// The cut the snapshot carries (format 3); the steps to it run after the import.
    #[serde(default)]
    compacted_before: u64,
}

/// Test hook: fail an install after its events are stored and before it is recorded, as a
/// crash there would.
#[cfg(test)]
static FAIL_AFTER_IMPORT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Test hook: every lib test that calls `install` holds this turn, so `FAIL_AFTER_IMPORT` is only ever
/// seen by the test that set it.
#[cfg(test)]
static INSTALL_TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The snapshot body. Format 1 is the 0.7.1 shape, byte for byte: no `format` or `revoked` key.
/// Format 2 is written only once a Revoke has committed (and the version gate passed).
#[derive(Serialize, Deserialize)]
struct SnapshotData {
    head: u64,
    events: Vec<DirectoryEvent>,
    #[serde(default = "format_one", skip_serializing_if = "is_format_one")]
    format: u32,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    revoked: BTreeSet<u64>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    removed: BTreeSet<u64>,
}

fn format_one() -> u32 {
    1
}

fn is_format_one(format: &u32) -> bool {
    *format == 1
}

/// Format 3 (the cut and the revoked set, with the kept events). It has no `events` key, which a
/// 0.7.1 reader requires, so a 0.7.1 member refuses it instead of installing it without its cut.
/// `deny_unknown_fields`: a later format is refused, not read as this one.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotV3 {
    head: u64,
    format: u32,
    compacted_before: u64,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    revoked: BTreeSet<u64>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    removed: BTreeSet<u64>,
    kept: Vec<DirectoryEvent>,
}

/// A snapshot body read in any format this member knows.
struct Decoded {
    head: u64,
    format: u32,
    compacted_before: u64,
    revoked: BTreeSet<u64>,
    removed: BTreeSet<u64>,
    events: Vec<DirectoryEvent>,
}

/// The format of a snapshot body, read for the snapshot precheck.
pub(crate) fn body_format(bytes: &[u8]) -> io::Result<u32> {
    Ok(decode(bytes)?.format)
}

fn decode(bytes: &[u8]) -> io::Result<Decoded> {
    let v: serde_json::Value = serde_json::from_slice(bytes).map_err(ioe)?;
    if v.get("format").and_then(|f| f.as_u64()) == Some(3) {
        let s: SnapshotV3 = serde_json::from_value(v).map_err(ioe)?;
        return Ok(Decoded {
            head: s.head,
            format: 3,
            compacted_before: s.compacted_before,
            revoked: s.revoked,
            removed: s.removed,
            events: s.kept,
        });
    }
    let d: SnapshotData = serde_json::from_value(v).map_err(ioe)?;
    check_format(d.format)?;
    Ok(Decoded {
        head: d.head,
        format: d.format,
        compacted_before: 0,
        revoked: d.revoked,
        removed: d.removed,
        events: d.events,
    })
}

/// The bytes of a snapshot in `format` (1 and 2 keep the 0.7.1 and format-2 layouts).
fn encode(
    head: u64,
    format: u32,
    compacted_before: u64,
    revoked: &BTreeSet<u64>,
    removed: &BTreeSet<u64>,
    events: Vec<DirectoryEvent>,
) -> io::Result<Vec<u8>> {
    let bytes = if format == 3 {
        serde_json::to_vec(&SnapshotV3 {
            head,
            format,
            compacted_before,
            revoked: revoked.clone(),
            removed: removed.clone(),
            kept: events,
        })
    } else {
        serde_json::to_vec(&SnapshotData {
            head,
            events,
            format,
            revoked: revoked.clone(),
            removed: removed.clone(),
        })
    };
    bytes.map_err(ioe)
}

/// The node ids in `old` that `new` no longer has, as a whole node set (voters and learners). A
/// voter removal leaves the outgoing voter in the joint config, so it fires at the uniform config;
/// a learner removal drops it from the joint config, so it fires there. A voter demoted to a
/// learner stays in the set.
fn departed(
    old: &StoredMembershipOf<TypeConfig>,
    new: &StoredMembershipOf<TypeConfig>,
) -> Vec<u64> {
    let kept: BTreeSet<u64> = new.membership().nodes().map(|(id, _)| *id).collect();
    old.membership()
        .nodes()
        .map(|(id, _)| *id)
        .filter(|id| !kept.contains(id))
        .collect()
}

/// The lowest format the committed state needs: 3 once history was
/// compacted, else 2 once a Revoke committed, else 1. A writer never writes a higher one.
fn snapshot_format(revoked: bool, compacted: bool) -> u32 {
    if compacted {
        3
    } else if revoked {
        2
    } else {
        1
    }
}

/// The formats this member reads. A newer one is refused, not guessed at.
fn check_format(format: u32) -> io::Result<()> {
    if (1..=3).contains(&format) {
        Ok(())
    } else {
        Err(ioe(format!(
            "snapshot format {format} is not one this member reads"
        )))
    }
}

#[derive(Clone)]
pub struct StateMachine {
    db: Arc<Database>,
    dir: Arc<Directory>,
    access: Arc<Access>,
    compactor: Option<Arc<dyn Compactor>>,
    /// Timings for metrics (see `Observer`). Silent unless the cluster set one.
    obs: Arc<dyn Observer>,
    /// Held while a Compact is applied with its `Applied` write, while a build reads `Applied` with
    /// the scan point, while a build swaps its record, and for each install step and the install's
    /// finish. `Gate::pinned` is set while a fallback build reads its pages with the lock released:
    /// a Compact apply or an install step waits on it. `Gate::installing` is set for a whole install:
    /// a build waits on it. Events applies never wait.
    lock: Arc<std::sync::Mutex<Gate>>,
    changed: Arc<std::sync::Condvar>,
    /// One build at a time: a build stages its body and then swaps the record, and two builds must
    /// not interleave those steps.
    build_gate: Arc<std::sync::Mutex<()>>,
    /// The snapshot bodies (`snapshots.redb`, next to raft.redb).
    bodies: Arc<Database>,
    /// Set when an install failed after its events were stored: the directory and the record are
    /// apart until a restart's `recover` finishes the install. Applies and builds refuse until then.
    poisoned: Arc<std::sync::atomic::AtomicBool>,
    /// Test only: each count makes one unpinned try return as if the scan point moved.
    #[cfg(test)]
    moves: Arc<std::sync::atomic::AtomicUsize>,
    /// Test only: how many builds took the pin.
    #[cfg(test)]
    pinned_builds: Arc<std::sync::atomic::AtomicUsize>,
    /// Test only: runs once between a build's first read and its pages (see `build_once` and
    /// `build_pinned`).
    #[cfg(test)]
    hook: Arc<std::sync::Mutex<TestHook>>,
    /// Test only: runs inside a body write, with its transaction open.
    #[cfg(test)]
    body_hook: Arc<std::sync::Mutex<TestHook>>,
    /// Test only: runs in an install after its marker is written, before the import.
    #[cfg(test)]
    install_hook: Arc<std::sync::Mutex<TestHook>>,
    /// Test only: runs once after the first page of an unpinned build's reads (see `kept_upto`).
    #[cfg(test)]
    page_hook: Arc<std::sync::Mutex<TestHook>>,
    /// Test only: fails an install after one cut step (once), as a crash between steps would.
    #[cfg(test)]
    fail_step: Arc<std::sync::atomic::AtomicBool>,
    /// Test only: fails an install after its body is staged and before its record is stored (once).
    #[cfg(test)]
    fail_before_finish: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(test)]
type TestHook = Option<Box<dyn FnOnce() + Send>>;

/// What the apply lock guards (see `StateMachine::lock`).
#[derive(Default)]
struct Gate {
    pinned: bool,
    installing: bool,
}

/// Clears the in-process install flag on every exit from an install, errors included. Once the
/// install is poisoned the flag stays up: builds wait on it and never read the half-installed state.
struct InstallFlag(
    Arc<std::sync::Mutex<Gate>>,
    Arc<std::sync::Condvar>,
    Arc<std::sync::atomic::AtomicBool>,
);

impl Drop for InstallFlag {
    fn drop(&mut self) {
        if !self.2.load(std::sync::atomic::Ordering::SeqCst) {
            lock_guard(&self.0).installing = false;
        }
        self.1.notify_all();
    }
}

/// Unpinned builds that restart on a moving scan point before the fallback pins it.
const BUILD_TRIES: usize = 3;

fn lock_guard<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    // A panic elsewhere leaves nothing half-written here (each section is one store commit), so
    // a poisoned lock is still safe to take.
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// A lock guard that reports, once released, how long it waited (under `op`) and how long it was
/// held (under `section`; None: the hold is not reported).
struct Held<'a, G> {
    guard: Option<G>,
    obs: &'a dyn Observer,
    op: &'static str,
    wait: f64,
    section: Option<&'static str>,
    since: Instant,
}

impl<G: Deref> Deref for Held<'_, G> {
    type Target = G::Target;
    fn deref(&self) -> &G::Target {
        self.guard.as_deref().expect("held until drop")
    }
}

impl<G: DerefMut> DerefMut for Held<'_, G> {
    fn deref_mut(&mut self) -> &mut G::Target {
        self.guard.as_deref_mut().expect("held until drop")
    }
}

impl<G> Drop for Held<'_, G> {
    fn drop(&mut self) {
        let secs = self.since.elapsed().as_secs_f64();
        // Released before the observer runs, so neither report is part of the hold.
        drop(self.guard.take());
        self.obs.lock_wait(self.op, self.wait);
        if let Some(section) = self.section {
            self.obs.lock_hold(section, secs);
        }
    }
}

/// Events per page when a snapshot is built (each page is read in its own transaction).
const BUILD_PAGE: usize = 1000;

fn head(dir: &Directory) -> io::Result<u64> {
    dir.store().head().map_err(ioe)
}

/// Whether the Raft state at `path` has never taken part in a cluster: no file, or no vote and
/// no log entry (a file that was only created, e.g. by a start that then failed, is still new).
pub(crate) fn is_new(path: &Path) -> Result<bool, String> {
    if !path.exists() {
        return Ok(true);
    }
    let db = Database::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let vote: Option<serde_json::Value> = get_meta(&db, "vote").map_err(|e| e.to_string())?;
    if vote.is_some() {
        return Ok(false);
    }
    let tx = db.begin_read().map_err(|e| e.to_string())?;
    let empty = match tx.open_table(LOG) {
        Ok(t) => t.first().map_err(|e| e.to_string())?.is_none(),
        Err(redb::TableError::TableDoesNotExist(_)) => true,
        Err(e) => return Err(e.to_string()),
    };
    Ok(empty)
}

/// [`open_observed`] with no observer, for tests.
#[cfg(test)]
pub(crate) fn open(
    path: &Path,
    dir: Arc<Directory>,
    id: u64,
    access: Arc<Access>,
    compactor: Option<Arc<dyn Compactor>>,
) -> Result<(LogStore, StateMachine), String> {
    open_observed(path, dir, id, access, compactor, Arc::new(crate::Silent))
}

pub(crate) fn open_observed(
    path: &Path,
    dir: Arc<Directory>,
    id: u64,
    access: Arc<Access>,
    compactor: Option<Arc<dyn Compactor>>,
    obs: Arc<dyn Observer>,
) -> Result<(LogStore, StateMachine), String> {
    let db = Arc::new(Database::create(path).map_err(|e| e.to_string())?);
    let bodies =
        Arc::new(Database::create(path.with_file_name(BODIES_FILE)).map_err(|e| e.to_string())?);
    // This Raft state belongs to one member id. Starting it under another (a changed
    // ordinal_ids mapping, a volume attached to the wrong pod) could make it vote twice.
    // State from before 0.4.1 has no record yet and is taken as this member's.
    match get_meta::<u64>(&db, "member_id").map_err(|e| e.to_string())? {
        Some(was) if was != id => {
            return Err(format!(
                "{}: this Raft state belongs to member {was}, not {id}. Check cluster.id / \
                 ordinal_ids, or give a replacement an empty volume and a new id",
                path.display()
            ));
        }
        Some(_) => {}
        None => put_meta(&db, "member_id", &id).map_err(|e| e.to_string())?,
    }
    if let Some(k) = &compactor {
        access.set_scan(k.clone());
    }
    let sm = StateMachine {
        db: db.clone(),
        dir,
        access: access.clone(),
        compactor,
        obs,
        lock: Arc::new(std::sync::Mutex::new(Gate::default())),
        changed: Arc::new(std::sync::Condvar::new()),
        build_gate: Default::default(),
        bodies,
        poisoned: Default::default(),
        #[cfg(test)]
        moves: Default::default(),
        #[cfg(test)]
        pinned_builds: Default::default(),
        #[cfg(test)]
        hook: Default::default(),
        #[cfg(test)]
        body_hook: Default::default(),
        #[cfg(test)]
        install_hook: Default::default(),
        #[cfg(test)]
        page_hook: Default::default(),
        #[cfg(test)]
        fail_step: Default::default(),
        #[cfg(test)]
        fail_before_finish: Default::default(),
    };
    sm.recover(id).map_err(|e| e.to_string())?;
    // A record from before snapshot bytes were stored (0.7.1, phase 1) gets its bytes now, from
    // the state it describes, so serving never has to build one.
    sm.ensure_snapshot_body().map_err(|e| e.to_string())?;
    let a: Applied = get_meta(&db, "applied")
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    access.set_committed(&a.membership);
    access.replace_revoked(a.revoked);
    access.replace_removed(a.removed);
    // A cut that predates this start still needs every joiner to have a compactor (`add_member`).
    if sm.scanned().map_err(|e| e.to_string())? > 0 {
        access.set_cut();
    }
    Ok((LogStore { db }, sm))
}

impl StateMachine {
    /// `Applied` is saved after the directory commit, so a crash in between leaves the
    /// directory exactly one entry ahead (commits are atomic). That entry is the next one.
    fn recover(&self, id: u64) -> io::Result<()> {
        if let Some(m) = get_meta::<Installing>(&self.db, "installing")? {
            let now = head(&self.dir)?;
            if now == m.target_head {
                // The snapshot's events are all in: the cut steps (resumed from the scan point),
                // then record what the install would have. The bytes are rebuilt at open.
                self.compact_to(m.compacted_before)?;
                self.finish_install(&m.meta, now, m.revoked, m.removed, m.compacted_before, None)?;
                return Ok(());
            }
            if now != m.from_head {
                return Err(ioe(format!(
                    "a Raft snapshot install was interrupted, and this member's directory (head {now}) is \
                     neither as before it (head {}) nor as after it (head {}). On a healthy member run \
                     `talaan cluster remove {id}`, then start this member with an empty data directory \
                     and a new id (Replication guide, \"A member lost its data\")",
                    m.from_head, m.target_head
                )));
            }
            // None of them went in: forget the install; the leader sends the snapshot again.
            self.clear_installing()?;
        }
        let mut a: Applied = get_meta(&self.db, "applied")?.unwrap_or_default();
        let now = head(&self.dir)?;
        if now == a.head {
            return Ok(());
        }
        if a.log_id.is_none() && a.head == 0 {
            return Err(ioe(
                "the directory has data but this member has no Raft state: start members from an empty directory, and bring old data in with seed (--seed-from)",
            ));
        }
        let next = a.log_id.as_ref().map_or(0, |l| l.index() + 1);
        let tx = self.db.begin_read().map_err(ioe)?;
        let t = tx.open_table(LOG).map_err(ioe)?;
        let e: EntryOf<TypeConfig> = match t.get(next).map_err(ioe)? {
            Some(v) => serde_json::from_slice(v.value()).map_err(ioe)?,
            None => return Err(ioe("directory is ahead of the Raft log; refusing to start")),
        };
        // A Revoke moves no directory event, so only an Events entry can be one ahead of the directory.
        if !matches!(e.payload, EntryPayload::Normal(Entry::Events(_))) || now < a.head {
            return Err(ioe("directory and Raft state disagree; refusing to start"));
        }
        a.log_id = Some(e.log_id());
        a.head = now;
        put_meta(&self.db, "applied", &a)
    }

    /// The directory's scan point. Without a compactor the store's boundary is the best this member
    /// knows: a 0 here would let a build write a format 1 body over rows that were compacted.
    fn scanned(&self) -> io::Result<u64> {
        match &self.compactor {
            Some(k) => k.compacted_scanned(),
            None => self.dir.store().compacted_before().map_err(ioe),
        }
    }

    /// The kept events up to `upto`, a page at a time. `None` when a compaction moved the scan point
    /// off `scanned` while the pages were read: the caller starts over. Pages are read without the
    /// Raft lock, so a compaction can land between them; only the scan point says it did.
    fn kept_upto(&self, upto: u64, scanned: u64) -> io::Result<Option<Vec<DirectoryEvent>>> {
        let mut out = Vec::new();
        let mut after = 0;
        while after < upto {
            let page = self
                .dir
                .store()
                .events_after(after, BUILD_PAGE)
                .map_err(ioe)?;
            let Some(last) = page.last() else { break };
            after = last.seq;
            out.extend(page.into_iter().filter(|e| e.seq <= upto));
            #[cfg(test)]
            {
                let hook = self.page_hook.lock().unwrap().take();
                if let Some(f) = hook {
                    f();
                }
            }
            if self.scanned()? != scanned {
                return Ok(None);
            }
        }
        Ok(Some(out))
    }

    /// The `Applied` write for one entry. A Compact is applied here too, so the store's compact and
    /// the record that says how far it went are one critical section: a build that holds
    /// the lock reads the two together.
    fn commit_applied(&self, compact: Option<u64>, mut rec: Applied) -> io::Result<Applied> {
        let start = Instant::now();
        let res = {
            // A Compact waits out a pinned build; Events applies go straight through.
            let _guard = if compact.is_some() {
                self.timed("compact", Some("compact"), || self.gate(false))
            } else {
                self.timed("apply", None, || lock_guard(&self.lock))
            };
            self.write_applied(compact, &mut rec)
        };
        let kind = if compact.is_some() {
            "compact"
        } else {
            "events"
        };
        self.obs.apply(kind, start.elapsed().as_secs_f64());
        res.map(|()| rec)
    }

    /// The store's compact (for a Compact entry) and the `Applied` write, under the apply lock.
    fn write_applied(&self, compact: Option<u64>, rec: &mut Applied) -> io::Result<()> {
        if let Some(before) = compact {
            let k = self
                .compactor
                .as_ref()
                .ok_or_else(|| ioe("a compaction entry reached a member with no compactor"))?;
            // Idempotent: the store makes a repeat a no-op, and a crash before this write replays the entry.
            k.compact(before)?;
            self.access.set_cut();
        }
        rec.head = head(&self.dir)?;
        put_meta(&self.db, "applied", rec)
    }

    /// Startup only. Gives a record with no stored bytes its bytes, rebuilt from the state it
    /// describes (so serving never has to), then drops every body no record names (a stop between
    /// a body write and its record leaves one).
    fn ensure_snapshot_body(&self) -> io::Result<()> {
        let rec = get_meta::<SnapshotRecord>(&self.db, "snapshot")?;
        if rec.is_some() && self.read_snapshot()?.is_none() {
            self.build()?;
        }
        let keep = get_meta::<SnapshotRecord>(&self.db, "snapshot")?.and_then(|r| r.body);
        let tx = self.bodies.begin_write().map_err(ioe)?;
        tx.open_table(BODIES)
            .map_err(ioe)?
            .retain(|k, _| Some(k) == keep)
            .map_err(ioe)?;
        tx.commit().map_err(ioe)
    }

    /// Cut this member's history to `cut` in steps of at most a window. Each step holds the lock
    /// and is one store transaction, so a crash between steps resumes from the scan point and a
    /// build waits for at most one step. Never clamps: the caller checked `cut <= head + 1`, and a
    /// step that moves nothing is an error, not a hang.
    fn compact_to(&self, cut: u64) -> io::Result<()> {
        if cut == 0 {
            return Ok(());
        }
        let Some(k) = self.compactor.as_ref() else {
            return Err(ioe(
                "this member has no compactor, so it cannot install a format 3 snapshot",
            ));
        };
        loop {
            let done = {
                let _gate = self.timed("install", Some("install_step"), || self.gate(false));
                let s = k.compacted_scanned()?;
                if s >= cut {
                    true
                } else {
                    k.compact((s + COMPACT_WINDOW).min(cut))?;
                    if k.compacted_scanned()? <= s {
                        return Err(ioe(format!(
                            "install step made no progress at scanned {s}, cut {cut}"
                        )));
                    }
                    #[cfg(test)]
                    if self
                        .fail_step
                        .swap(false, std::sync::atomic::Ordering::SeqCst)
                    {
                        return Err(ioe("injected: stopped after a cut step"));
                    }
                    false
                }
            };
            if done {
                return Ok(());
            }
        }
    }
}

/// A META value as bytes, without decoding it.
#[cfg(test)]
fn meta_bytes(db: &Database, key: &str) -> io::Result<Option<Vec<u8>>> {
    let tx = db.begin_read().map_err(ioe)?;
    let t = match tx.open_table(META) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(e) => return Err(ioe(e)),
    };
    Ok(t.get(key).map_err(ioe)?.map(|v| v.value().to_vec()))
}

/// A log id as the body header stores it: the index plus one, so 0 is no log id.
fn log_key(l: &Option<LogIdOf<TypeConfig>>) -> u64 {
    l.as_ref().map_or(0, |l| l.index() + 1)
}

/// The stored body under `key`: the log key and head it was staged with, then its bytes.
fn body_bytes(db: &Database, key: u64) -> io::Result<Option<(u64, u64, Vec<u8>)>> {
    let tx = db.begin_read().map_err(ioe)?;
    let t = match tx.open_table(BODIES) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(e) => return Err(ioe(e)),
    };
    let Some(v) = t.get(key).map_err(ioe)? else {
        return Ok(None);
    };
    let b = v.value();
    if b.len() < 16 {
        return Err(ioe("snapshot body is truncated"));
    }
    let log = u64::from_be_bytes(b[0..8].try_into().map_err(ioe)?);
    let head = u64::from_be_bytes(b[8..16].try_into().map_err(ioe)?);
    Ok(Some((log, head, b[16..].to_vec())))
}

/// The record and body of a snapshot of `a`, with its events read at `scanned`. Encoding runs
/// unlocked; the record's `body` is set when the body is staged.
fn encode_snapshot(
    a: Applied,
    scanned: u64,
    events: Vec<DirectoryEvent>,
) -> io::Result<(SnapshotRecord, Vec<u8>)> {
    let format = snapshot_format(!a.revoked.is_empty() || !a.removed.is_empty(), scanned > 0);
    let cut = if format == 3 { scanned } else { 0 };
    let body = encode(a.head, format, cut, &a.revoked, &a.removed, events)?;
    let rec = SnapshotRecord {
        meta: SnapshotMetaOf::<TypeConfig> {
            last_log_id: a.log_id,
            last_membership: a.membership,
        },
        head: a.head,
        revoked: a.revoked,
        compacted_before: cut,
        body: None,
    };
    Ok((rec, body))
}

/// What `store_record` did with a staged snapshot.
enum Stored {
    /// The record now names the staged body; the previous body (if any) is unreferenced.
    Yes(Option<u64>),
    /// A newer snapshot is already stored: the staged body is unreferenced.
    Newer,
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, DirError> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(ioe)?
        .map_err(ioe)
}

impl RaftSnapshotBuilder<TypeConfig> for StateMachine {
    type SnapshotData = Cursor<Vec<u8>>;

    async fn build_snapshot(
        &mut self,
    ) -> Result<SnapshotOf<TypeConfig, Cursor<Vec<u8>>>, io::Error> {
        let me = self.clone();
        off(move || me.build()).await
    }
}

impl StateMachine {
    fn install(
        &self,
        meta: SnapshotMetaOf<TypeConfig>,
        snapshot: Cursor<Vec<u8>>,
    ) -> io::Result<()> {
        self.refuse_if_poisoned()?;
        let data = decode(snapshot.get_ref())?;
        // Builds wait for this install, so none reads the directory while it is half installed. The
        // flag clears on every exit.
        let _flag = self.begin_install();
        let have = head(&self.dir)?;
        if have > data.head {
            return Err(ioe("snapshot is older than this member's directory"));
        }
        let scanned = self.scanned()?;
        if data.format < 3 && scanned > 0 {
            // A format 1 or 2 snapshot carries no cut, so it cannot describe a compacted member.
            return Err(ioe(format!(
                "refusing a format {} snapshot: this member's history was compacted up to {scanned}; \
                 the snapshot must be format 3",
                data.format
            )));
        }
        let cut = data.compacted_before;
        if data.format == 3 {
            if cut == 0 || cut > data.head + 1 {
                return Err(ioe(format!(
                    "format 3 snapshot with cut {cut} for head {} is not one this member accepts",
                    data.head
                )));
            }
            if scanned > cut {
                return Err(ioe(format!(
                    "snapshot's cut {cut} is behind this member's scan point {scanned}"
                )));
            }
            // Rows at or above the cut run contiguously from it to the head (rows below it may
            // have gaps). The head row is always kept, so the last row is the head.
            let tail: Vec<u64> = data
                .events
                .iter()
                .filter(|e| e.seq >= cut)
                .map(|e| e.seq)
                .collect();
            if tail != (cut..=data.head).collect::<Vec<_>>()
                || data.events.last().map_or(0, |e| e.seq) != data.head
            {
                return Err(ioe(format!(
                    "snapshot's events do not match its cut {cut} and head {}",
                    data.head
                )));
            }
        }
        let data_revoked = data.revoked.clone();
        // The local removed set is kept: a snapshot never un-drops an id this member already dropped.
        let mut data_removed = data.removed.clone();
        let local: Applied = get_meta(&self.db, "applied")?.unwrap_or_default();
        data_removed.extend(local.removed);
        // A member this one still lists but the snapshot's config drops was removed by a change this
        // member missed (its log may be gone); the snapshot does not carry that change's record.
        if meta.last_membership.log_id().is_some() {
            data_removed.extend(departed(&local.membership, &meta.last_membership));
        }
        let events: Vec<DirectoryEvent> =
            data.events.into_iter().filter(|e| e.seq > have).collect();
        if data.format < 3 {
            // Only a snapshot that brings this member exactly to its stated head counts: contiguous
            // events from the next one to `data.head` (none when this member is already there), so
            // the finished install and a restart's `recover` agree on what complete means.
            let contiguous = events.iter().zip(have + 1..).all(|(e, want)| e.seq == want);
            let ends = events.last().map_or(have, |e| e.seq);
            if !contiguous || ends != data.head {
                return Err(ioe(format!(
                    "snapshot doesn't continue this member's directory (head {have}) to its head {}",
                    data.head
                )));
            }
        }
        let target_head = data.head;
        put_meta(
            &self.db,
            "installing",
            &Installing {
                meta: meta.clone(),
                from_head: have,
                target_head,
                revoked: data_revoked.clone(),
                removed: data_removed.clone(),
                compacted_before: cut,
            },
        )?;
        #[cfg(test)]
        {
            let hook = self.install_hook.lock().unwrap().take();
            if let Some(f) = hook {
                f();
            }
        }
        // Without the apply lock: the import is one atomic store transaction, and a build waits on
        // the install flag instead.
        // All or nothing (talaan-core `replicate_batch`, with an atomic store): a member that
        // stops during an install restarts with either none or all of them (see `recover`).
        if let Err(e) = self.dir.replicate_batch(&events) {
            // Keep the import's error. Only a head back where it was clears the marker; any other
            // state (or a head that cannot be read) is a half install.
            if matches!(head(&self.dir), Ok(h) if h == have) {
                self.clear_installing()?;
            } else {
                self.poisoned
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            return Err(ioe(e));
        }
        // Past the import, a failure leaves the directory and the record apart until a restart
        // finishes the install, so the state machine refuses applies and builds from here on.
        let steps = move || -> io::Result<()> {
            #[cfg(test)]
            if FAIL_AFTER_IMPORT.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(ioe(
                    "injected: stopped after the snapshot's events were stored",
                ));
            }
            let now = head(&self.dir)?;
            if now != target_head {
                // The store took a batch but its head isn't the snapshot's: leave the marker, so a
                // restart refuses rather than run on it.
                return Err(ioe(format!(
                    "snapshot install left the directory at head {now}, expected {target_head}"
                )));
            }
            self.compact_to(cut)?;
            let key = self.stage_body(snapshot.get_ref(), log_key(&meta.last_log_id), now)?;
            #[cfg(test)]
            if self
                .fail_before_finish
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(ioe("injected: stopped after the body was staged"));
            }
            self.finish_install(&meta, now, data_revoked, data_removed, cut, Some(key))
        };
        let out = steps();
        if out.is_err() {
            self.poisoned
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        out
    }

    /// Refuses while an install is poisoned (see `poisoned`): only a restart finishes it.
    fn refuse_if_poisoned(&self) -> io::Result<()> {
        if self.poisoned.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(ioe(
                "a snapshot install stopped after its events were stored; restart this member to finish the install",
            ));
        }
        Ok(())
    }

    /// Record an installed snapshot (`Applied`, the snapshot record and the marker's removal) in one
    /// write under the lock. A member that stops before it finds the marker and finishes again.
    /// `body` None (a restart finishing an install): the bytes are rebuilt from the state at open.
    fn finish_install(
        &self,
        meta: &SnapshotMetaOf<TypeConfig>,
        now: u64,
        revoked: BTreeSet<u64>,
        removed: BTreeSet<u64>,
        compacted_before: u64,
        body: Option<u64>,
    ) -> io::Result<()> {
        let a = Applied {
            log_id: meta.last_log_id,
            membership: meta.last_membership.clone(),
            head: now,
            revoked: revoked.clone(),
            removed: removed.clone(),
        };
        let rec = SnapshotRecord {
            meta: meta.clone(),
            head: now,
            revoked: revoked.clone(),
            compacted_before,
            body,
        };
        if compacted_before > 0 {
            self.access.set_cut();
        }
        let prev = {
            let _gate = self.timed("install", Some("install_step"), || self.gate(false));
            let tx = self.db.begin_write().map_err(ioe)?;
            let prev = {
                let mut t = tx.open_table(META).map_err(ioe)?;
                let prev = t
                    .get("snapshot")
                    .map_err(ioe)?
                    .and_then(|v| serde_json::from_slice::<SnapshotRecord>(v.value()).ok())
                    .and_then(|r| r.body);
                t.insert("applied", serde_json::to_vec(&a).map_err(ioe)?.as_slice())
                    .map_err(ioe)?;
                t.insert(
                    "snapshot",
                    serde_json::to_vec(&rec).map_err(ioe)?.as_slice(),
                )
                .map_err(ioe)?;
                t.remove(SNAPSHOT_BODY).map_err(ioe)?;
                t.remove("installing").map_err(ioe)?;
                prev
            };
            tx.commit().map_err(ioe)?;
            self.access.set_committed(&a.membership);
            self.access.replace_revoked(revoked);
            self.access.replace_removed(removed);
            prev
        };
        self.prune_body(prev)
    }

    fn clear_installing(&self) -> io::Result<()> {
        let tx = self.db.begin_write().map_err(ioe)?;
        tx.open_table(META)
            .map_err(ioe)?
            .remove("installing")
            .map_err(ioe)?;
        tx.commit().map_err(ioe)
    }

    /// A snapshot of the state at `Applied`, stored with its record. `Applied` is read before the
    /// scan point. The store can be one Compact ahead of `Applied` (the store commits first), so the
    /// snapshot may hold a newer cut than its log id: a follower that installs it then applies that
    /// Compact entry again, which is a no-op. The reverse pairing (an older cut under a newer log
    /// id) cannot happen. A cut that lands during the pages restarts the build. Only storage errors
    /// are returned.
    fn build(&self) -> io::Result<SnapshotOf<TypeConfig, Cursor<Vec<u8>>>> {
        let start = Instant::now();
        match self.build_tries() {
            Ok(snap) => {
                self.obs
                    .snapshot_build(start.elapsed().as_secs_f64(), snap.snapshot.get_ref().len());
                Ok(snap)
            }
            Err(e) => {
                self.obs
                    .snapshot_build_failed(start.elapsed().as_secs_f64());
                Err(e)
            }
        }
    }

    /// The unpinned tries, then the pin (see `build_once` and `build_pinned`).
    fn build_tries(&self) -> io::Result<SnapshotOf<TypeConfig, Cursor<Vec<u8>>>> {
        self.refuse_if_poisoned()?;
        let _one = lock_guard(&self.build_gate);
        for _ in 0..BUILD_TRIES {
            if let Some(snap) = self.build_once()? {
                return Ok(snap);
            }
        }
        // Still moving after the tries: pin the scan point while the pages run (the lock is not held).
        self.build_pinned()
    }

    /// Applied and the scan point, read together: a Compact moves the scan point and writes Applied
    /// under `lock`, and an install holds it, so the pair is consistent when read under it.
    fn applied_and_scanned(&self) -> io::Result<(Applied, u64)> {
        let a: Applied = get_meta(&self.db, "applied")?.unwrap_or_default();
        Ok((a, self.scanned()?))
    }

    /// Takes a lock with `take` and returns a guard. Once released, the guard reports the wait under
    /// `op` and, if `section` is set, the hold under `section`.
    fn timed<'a, G>(
        &'a self,
        op: &'static str,
        section: Option<&'static str>,
        take: impl FnOnce() -> G,
    ) -> Held<'a, G> {
        let start = Instant::now();
        let guard = take();
        Held {
            guard: Some(guard),
            obs: self.obs.as_ref(),
            op,
            wait: start.elapsed().as_secs_f64(),
            section,
            since: Instant::now(),
        }
    }

    /// Waits out a pinned build and an install, then takes the lock. A build's read and final check
    /// use this, and so do an install's steps and finish (`wait_install` false: only the pin).
    fn gate(&self, wait_install: bool) -> std::sync::MutexGuard<'_, Gate> {
        let mut g = lock_guard(&self.lock);
        while g.pinned || (wait_install && g.installing) {
            g = self.changed.wait(g).unwrap_or_else(|p| p.into_inner());
        }
        g
    }

    /// Marks an install running in this process. It waits out a pinned build first.
    fn begin_install(&self) -> InstallFlag {
        self.timed("install", Some("install_step"), || self.gate(false))
            .installing = true;
        InstallFlag(
            self.lock.clone(),
            self.changed.clone(),
            self.poisoned.clone(),
        )
    }

    /// The kept events up to `a.head`, read at `scanned`. `Ok(None)`: the scan point moved during
    /// the reads (only possible unpinned).
    fn pages_at(&self, a: &Applied, scanned: u64) -> io::Result<Option<Vec<DirectoryEvent>>> {
        // A cut past head + 1 is never a valid pairing (a follower refuses it). The consistent read
        // makes it impossible, so it is an error, not a retry.
        if scanned > a.head + 1 {
            return Err(ioe(format!(
                "scan point {scanned} is past applied head {} + 1",
                a.head
            )));
        }
        self.kept_upto(a.head, scanned)
    }

    /// Writes `body` in its own transaction in the bodies database and returns its key. Nothing
    /// refers to it until `store_record` does.
    fn stage_body(&self, body: &[u8], log: u64, head_at: u64) -> io::Result<u64> {
        let tx = self.bodies.begin_write().map_err(ioe)?;
        #[cfg(test)]
        {
            let hook = self.body_hook.lock().unwrap().take();
            if let Some(f) = hook {
                f();
            }
        }
        let key = {
            let mut t = tx.open_table(BODIES).map_err(ioe)?;
            let mut keys = tx.open_table(BODY_KEYS).map_err(ioe)?;
            // Past the last key handed out and past every row, so a key is never reused.
            let last = keys.get("last").map_err(ioe)?.map_or(0, |v| v.value());
            let top = t.last().map_err(ioe)?.map_or(0, |(k, _)| k.value());
            let key = last.max(top) + 1;
            keys.insert("last", key).map_err(ioe)?;
            let mut value = Vec::with_capacity(16 + body.len());
            value.extend_from_slice(&log.to_be_bytes());
            value.extend_from_slice(&head_at.to_be_bytes());
            value.extend_from_slice(body);
            t.insert(key, value.as_slice()).map_err(ioe)?;
            key
        };
        tx.commit().map_err(ioe)?;
        Ok(key)
    }

    /// Deletes a body that no record names any more.
    fn prune_body(&self, key: Option<u64>) -> io::Result<()> {
        let Some(key) = key else { return Ok(()) };
        let tx = self.bodies.begin_write().map_err(ioe)?;
        {
            let mut t = tx.open_table(BODIES).map_err(ioe)?;
            t.remove(key).map_err(ioe)?;
        }
        tx.commit().map_err(ioe)
    }

    /// After a record decision: the body that lost its record goes, or the staged body that never
    /// got one.
    fn settle(&self, out: Stored, key: u64) -> io::Result<()> {
        match out {
            Stored::Yes(prev) => self.prune_body(prev),
            Stored::Newer => self.prune_body(Some(key)),
        }
    }

    /// The newest stored snapshot and its bytes. A swap moves the record before it prunes the old
    /// body, so a read that loses that race reads the record again.
    fn read_snapshot(&self) -> io::Result<Option<(SnapshotRecord, Vec<u8>)>> {
        for _ in 0..3 {
            let Some(rec) = get_meta::<SnapshotRecord>(&self.db, "snapshot")? else {
                return Ok(None);
            };
            let Some(key) = rec.body else {
                return Ok(None);
            };
            match body_bytes(&self.bodies, key)? {
                // The body must be the one the record names (a partial restore can pair files
                // that do not belong together).
                Some((log, head_at, bytes))
                    if log == log_key(&rec.meta.last_log_id) && head_at == rec.head =>
                {
                    return Ok(Some((rec, bytes)));
                }
                Some(_) => return Ok(None),
                // A swap moved the record before it pruned the body: read the record again.
                None => {}
            }
        }
        Ok(None)
    }

    /// Points the record at a staged body, unless a newer snapshot is already stored. The caller
    /// holds the lock. This is the only write a build makes to raft.redb, and it is small.
    fn store_record(&self, mut rec: SnapshotRecord, key: u64) -> io::Result<Stored> {
        // Builds run beside installs: never replace a newer record with this older one. Read and
        // write in one transaction, and compare log ids (the head does not move on a Compact).
        let tx = self.db.begin_write().map_err(ioe)?;
        let out = {
            let mut t = tx.open_table(META).map_err(ioe)?;
            let cur = t
                .get("snapshot")
                .map_err(ioe)?
                .and_then(|v| serde_json::from_slice::<SnapshotRecord>(v.value()).ok());
            let newer = cur.as_ref().is_some_and(|c| {
                c.meta.last_log_id.map(|l| l.index()) > rec.meta.last_log_id.map(|l| l.index())
            });
            if newer {
                Stored::Newer
            } else {
                rec.body = Some(key);
                t.insert(
                    "snapshot",
                    serde_json::to_vec(&rec).map_err(ioe)?.as_slice(),
                )
                .map_err(ioe)?;
                // A 0.7.1 body is not served any more; keeping it would waste the space.
                t.remove(SNAPSHOT_BODY).map_err(ioe)?;
                Stored::Yes(cur.and_then(|c| c.body))
            }
        };
        tx.commit().map_err(ioe)?;
        Ok(out)
    }

    /// One unpinned build. The lock is held only for the read and the final check; pages and
    /// encoding run beside applies. `Ok(None)`: the scan point moved; the caller tries again.
    fn build_once(&self) -> io::Result<Option<SnapshotOf<TypeConfig, Cursor<Vec<u8>>>>> {
        #[cfg(test)]
        if self.moves.load(std::sync::atomic::Ordering::SeqCst) > 0 {
            self.moves.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            return Ok(None);
        }
        let (a, scanned) = {
            let _read = self.gate(true);
            self.applied_and_scanned()?
        };
        #[cfg(test)]
        {
            let hook = self.hook.lock().unwrap().take();
            if let Some(f) = hook {
                f();
            }
        }
        let Some(events) = self.pages_at(&a, scanned)? else {
            return Ok(None);
        };
        let (rec, body) = encode_snapshot(a, scanned, events)?;
        let (meta, key) = (
            rec.meta.clone(),
            self.stage_body(&body, log_key(&rec.meta.last_log_id), rec.head)?,
        );
        let out = {
            // The final check: no Compact since the read (the scan point is the only thing that says so).
            let _final = self.timed("build_final", Some("build_final"), || self.gate(true));
            if self.scanned()? == scanned {
                Some(self.store_record(rec, key)?)
            } else {
                None
            }
        };
        match out {
            None => {
                self.prune_body(Some(key))?;
                Ok(None)
            }
            Some(out) => {
                self.settle(out, key)?;
                Ok(Some(SnapshotOf::<TypeConfig, Cursor<Vec<u8>>> {
                    meta,
                    snapshot: Cursor::new(body),
                }))
            }
        }
    }

    /// The fallback once the tries run out: the scan point is pinned while the pages are read. The
    /// lock is held only to read and to set the pin. A Compact apply or an install step waits for the
    /// pin; Events applies keep flowing, so the stall is at most one build's pages. Encoding and the
    /// body write run after the pin is released (the record swap checks log ids).
    fn build_pinned(&self) -> io::Result<SnapshotOf<TypeConfig, Cursor<Vec<u8>>>> {
        struct Unpin<'a>(&'a StateMachine);
        impl Drop for Unpin<'_> {
            fn drop(&mut self) {
                lock_guard(&self.0.lock).pinned = false;
                self.0.changed.notify_all();
            }
        }
        let (a, scanned) = {
            let mut gate = self.gate(true);
            let read = self.applied_and_scanned()?;
            gate.pinned = true;
            read
        };
        let events = {
            let _unpin = Unpin(self);
            #[cfg(test)]
            self.pinned_builds
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            #[cfg(test)]
            {
                let hook = self.hook.lock().unwrap().take();
                if let Some(f) = hook {
                    f();
                }
            }
            self.pages_at(&a, scanned)?
                .ok_or_else(|| ioe("the scan point moved while the build was pinned"))?
        };
        let (rec, body) = encode_snapshot(a, scanned, events)?;
        let (meta, key) = (
            rec.meta.clone(),
            self.stage_body(&body, log_key(&rec.meta.last_log_id), rec.head)?,
        );
        let out = {
            let _final = self.timed("build_final", Some("build_final"), || self.gate(true));
            self.store_record(rec, key)?
        };
        self.settle(out, key)?;
        Ok(SnapshotOf::<TypeConfig, Cursor<Vec<u8>>> {
            meta,
            snapshot: Cursor::new(body),
        })
    }
}

impl RaftStateMachine<TypeConfig> for StateMachine {
    type SnapshotData = Cursor<Vec<u8>>;
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogIdOf<TypeConfig>>, StoredMembershipOf<TypeConfig>), io::Error> {
        let db = self.db.clone();
        let a: Applied = off(move || Ok(get_meta(&db, "applied")?.unwrap_or_default())).await?;
        Ok((a.log_id, a.membership))
    }

    async fn apply<S>(&mut self, mut entries: S) -> Result<(), io::Error>
    where
        S: Stream<Item = Result<EntryResponder<TypeConfig>, io::Error>> + Unpin + OptionalSend,
    {
        self.refuse_if_poisoned()?;
        let db = self.db.clone();
        let mut a: Applied = off(move || Ok(get_meta(&db, "applied")?.unwrap_or_default())).await?;
        while let Some((entry, responder)) = entries.try_next().await? {
            let log_id = entry.log_id();
            let mut revoked = None;
            let mut compact = None;
            let mut membership = false;
            let mut dropped = Vec::new();
            let out = match entry.payload {
                EntryPayload::Blank => vec![],
                EntryPayload::Normal(Entry::Events(batch)) => {
                    let dir = self.dir.clone();
                    blocking(move || dir.apply_committed(batch.0)).await?
                }
                EntryPayload::Normal(Entry::Revoke(r)) => {
                    a.revoked.insert(r.revoke);
                    revoked = Some(r.revoke);
                    vec![]
                }
                EntryPayload::Normal(Entry::Compact(c)) => {
                    // Refused without a compactor: skipping it would keep history the leader cut, and
                    // the member would diverge silently. The error halts this member (openraft
                    // treats an apply error as fatal); the gate keeps such a member out of cuts.
                    if self.compactor.is_none() {
                        return Err(ioe(format!(
                            "compaction entry at log index {} cannot be applied: this member has no \
                             compactor (Cluster::with_compactor). It would keep history the cluster cut",
                            log_id.index()
                        )));
                    }
                    // Applied with the store's compact, under the lock (see `commit_applied`).
                    compact = Some(c.compact.before);
                    vec![]
                }
                EntryPayload::Membership(m) => {
                    let next = StoredMembershipOf::<TypeConfig>::new(Some(log_id), m);
                    dropped = departed(&a.membership, &next);
                    a.removed.extend(dropped.iter().copied());
                    a.membership = next;
                    membership = true;
                    vec![]
                }
            };
            a.log_id = Some(log_id);
            let sm = self.clone();
            let rec = a.clone();
            a = off(move || sm.commit_applied(compact, rec)).await?;
            if membership {
                self.access.set_committed(&a.membership);
            }
            // Only after the record above: a crash in between replays the Revoke, and inserting twice is a no-op.
            if let Some(id) = revoked {
                self.access.add_revoked(id);
            }
            self.access.add_removed(dropped);
            if let Some(r) = responder {
                r.send(out);
            }
        }
        Ok(())
    }

    async fn try_create_snapshot_builder(&mut self, force: bool) -> Option<Self::SnapshotBuilder> {
        if self.poisoned.load(std::sync::atomic::Ordering::SeqCst) {
            return None;
        }
        // A forced build (a follower needs a snapshot now) always runs, format 3 included: the
        // follower is behind, and a format 3 snapshot is only ever made once the gate passed for a cut
        // (the gate is checked on the policy path). A policy build waits when a Revoke is in the
        // snapshot and a member may be too old to read format 2, or when history was cut and a member
        // may lack a compactor.
        if !force {
            let me = self.clone();
            let read = off(move || {
                // An install in progress holds the lock: defer rather than wait for it here.
                if lock_guard(&me.lock).installing {
                    return Ok(None);
                }
                let a: Applied = get_meta(&me.db, "applied")?.unwrap_or_default();
                Ok(Some((a, me.scanned()?)))
            })
            .await;
            let (a, scanned) = match read {
                Ok(Some(read)) => read,
                Ok(None) => {
                    tracing::info!("snapshot deferred: a snapshot install is in progress");
                    return None;
                }
                Err(_) => return None,
            };
            // A format 2 or 3 snapshot needs every member to read it. A
            // format 3 one also needs every member to keep the history the cut removes (a compactor).
            // A down member counts by its last answer (see `Access::routine_compaction_ok`): the
            // Compact and Revoke proposals that made this history needed fresh answers.
            let members = a.membership.membership().nodes().map(|(id, _)| *id);
            let ok = if scanned > 0 {
                self.access.routine_compaction_ok(members)
            } else if !a.revoked.is_empty() {
                self.access.routine_release_ok(members)
            } else {
                true
            };
            if !ok {
                tracing::warn!(
                    "snapshot deferred: the version gate does not pass (a member's release is unknown or old)"
                );
                return None;
            }
        }
        Some(self.clone())
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMetaOf<TypeConfig>,
        snapshot: Self::SnapshotData,
    ) -> Result<(), io::Error> {
        let (me, meta) = (self.clone(), meta.clone());
        off(move || me.install(meta, snapshot)).await
    }

    /// Serves the stored bytes of the newest snapshot: they are complete, so they do not depend on
    /// the directory after they were made. None when there is no stored snapshot; openraft then asks
    /// the builder (which may defer). Never builds here: a build on the replication worker would
    /// hold up the worker and could race an install.
    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<SnapshotOf<TypeConfig, Self::SnapshotData>>, io::Error> {
        let me = self.clone();
        // No stored bytes: openraft asks the builder for a new one (`open` repairs a record that
        // lacks bytes, so this is only a record that was never written).
        let read = off(move || me.read_snapshot()).await?;
        Ok(
            read.map(|(rec, body)| SnapshotOf::<TypeConfig, Cursor<Vec<u8>>> {
                meta: rec.meta,
                snapshot: Cursor::new(body),
            }),
        )
    }
}

#[cfg(test)]
mod install_tests {
    //! A member that stops in the middle of installing a snapshot restarts cleanly: with all of
    //! the snapshot in, `recover` records it; with none of it, it forgets the install; with part
    //! of it (a store that can't import atomically), it refuses to start and says what to do.
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use talaan_core::{Entry, Principal};

    fn dir(path: &Path) -> Arc<Directory> {
        let store = talaan_store_redb::RedbStore::open(&path.join("talaan.redb")).unwrap();
        Arc::new(Directory::new(Arc::new(store), vec![], "dc=x", "cn=admin,dc=x", "pw").unwrap())
    }

    /// A primary's whole log (bootstrap and two people) as a snapshot.
    fn snapshot() -> (u64, Vec<DirectoryEvent>) {
        let t = tempfile::tempdir().unwrap();
        let d = dir(t.path());
        d.bootstrap(&["dc=x".into()]).unwrap();
        for u in ["ann", "bob"] {
            d.add(
                &Principal::Admin("cn=test".into()),
                Entry::new(format!("uid={u},dc=x"))
                    .with("objectClass", &["top", "inetOrgPerson"])
                    .with("uid", &[u])
                    .with("cn", &[u])
                    .with("sn", &[u]),
            )
            .unwrap();
        }
        let evs = d.store().events_after(0, usize::MAX).unwrap();
        (d.store().head().unwrap(), evs)
    }

    fn bytes(head: u64, events: Vec<DirectoryEvent>) -> Cursor<Vec<u8>> {
        Cursor::new(
            serde_json::to_vec(&SnapshotData {
                head,
                events,
                format: 1,
                revoked: BTreeSet::new(),
                removed: BTreeSet::new(),
            })
            .unwrap(),
        )
    }

    fn marker(sm: &StateMachine) -> Option<Installing> {
        get_meta(&sm.db, "installing").unwrap()
    }

    #[test]
    fn departed_ids_leave_only_when_the_final_config_drops_them() {
        let node = || crate::Member {
            raft_url: String::new(),
            ldap_url: String::new(),
            api_url: String::new(),

            spki: None,
        };
        let cfg = |voters: Vec<BTreeSet<u64>>, nodes: &[u64]| {
            StoredMembershipOf::<TypeConfig>::new(
                None,
                openraft::Membership::new(
                    voters,
                    nodes
                        .iter()
                        .map(|id| (*id, node()))
                        .collect::<std::collections::BTreeMap<_, _>>(),
                )
                .unwrap(),
            )
        };
        let old = cfg(vec![BTreeSet::from([1, 2, 3])], &[1, 2, 3]);
        // Joint: 3 has left the voters but is still in the node set, so it is not dropped yet.
        let joint = cfg(
            vec![BTreeSet::from([1, 2, 3]), BTreeSet::from([1, 2])],
            &[1, 2, 3],
        );
        assert!(departed(&old, &joint).is_empty());
        let fin = cfg(vec![BTreeSet::from([1, 2])], &[1, 2]);
        assert_eq!(departed(&joint, &fin), vec![3]);
        // A voter demoted to a learner stays in the node set: not dropped.
        let demoted = cfg(vec![BTreeSet::from([1, 2])], &[1, 2, 3]);
        assert!(departed(&old, &demoted).is_empty());
    }

    #[test]
    fn departed_fires_at_the_goal_of_a_real_change_members_joint() {
        // The configs come from openraft's own ChangeMembers::apply and joint_with, not hand-built.
        use openraft::ChangeMembers;
        use openraft::membership::{RaftMembership, RaftMembershipEdit};
        use std::collections::BTreeMap;
        let node = || crate::Member {
            raft_url: String::new(),
            ldap_url: String::new(),
            api_url: String::new(),

            spki: None,
        };
        let nodes = |ids: &[u64]| {
            ids.iter()
                .map(|id| (*id, node()))
                .collect::<BTreeMap<_, _>>()
        };
        let stored = |m: openraft::Membership<u64, crate::Member>| {
            StoredMembershipOf::<TypeConfig>::new(None, m)
        };
        let old = openraft::Membership::<u64, crate::Member>::new(
            vec![BTreeSet::from([1, 2, 3])],
            nodes(&[1, 2, 3]),
        )
        .unwrap();
        let goal = ChangeMembers::RemoveVoters(BTreeSet::from([3]))
            .apply(&old, false)
            .unwrap();
        let joint = old.joint_with(&goal);
        assert!(departed(&stored(old.clone()), &stored(joint.clone())).is_empty());
        assert_eq!(departed(&stored(joint), &stored(goal)), vec![3]);

        // A learner is dropped by the joint config itself, so it fires there.
        let old = openraft::Membership::<u64, crate::Member>::new(
            vec![BTreeSet::from([1, 2])],
            nodes(&[1, 2, 3]),
        )
        .unwrap();
        let goal = ChangeMembers::RemoveNodes(BTreeSet::from([3]))
            .apply(&old, false)
            .unwrap();
        let joint = old.joint_with(&goal);
        assert_eq!(departed(&stored(old), &stored(joint)), vec![3]);
    }

    #[test]
    fn an_installed_snapshot_carries_the_removed_set_across_a_restart() {
        let _turn = INSTALL_TURN.lock().unwrap_or_else(|e| e.into_inner());
        // A member that installs a snapshot taken after a removal refuses the removed id, and still
        // does after a restart: the set is in the body and is written with the applied record.
        let t = tempfile::tempdir().unwrap();
        let access = Arc::new(Access::new(1));
        let (log, sm) = open(
            &t.path().join("raft.redb"),
            dir(t.path()),
            1,
            access.clone(),
            None,
        )
        .unwrap();
        let (head, evs) = snapshot();
        let body = encode(head, 2, 0, &BTreeSet::new(), &BTreeSet::from([3]), evs).unwrap();
        sm.install(SnapshotMetaOf::<TypeConfig>::default(), Cursor::new(body))
            .unwrap();
        assert!(
            access.is_removed(3),
            "the install applies the snapshot's removed set"
        );
        drop((log, sm));
        let fresh_access = Arc::new(Access::new(1));
        let _reopened = open(
            &t.path().join("raft.redb"),
            dir(t.path()),
            1,
            fresh_access.clone(),
            None,
        )
        .unwrap();
        assert!(
            fresh_access.is_removed(3),
            "the removal is restored on open"
        );
    }

    #[test]
    fn a_failed_install_after_import_refuses_builds_until_restart() {
        // The events are stored but the record is not: the directory and the record are apart.
        // The process must not build (or apply) on that state; only a restart finishes the install.
        let _turn = INSTALL_TURN.lock().unwrap_or_else(|e| e.into_inner());
        let t = tempfile::tempdir().unwrap();
        let d = dir(t.path());
        let (_, mut sm) = open(
            &t.path().join("raft.redb"),
            d.clone(),
            1,
            Arc::new(Access::new(1)),
            None,
        )
        .unwrap();
        let (head, evs) = snapshot();
        sm.fail_before_finish.store(true, Ordering::SeqCst);
        let r = sm.install(SnapshotMetaOf::<TypeConfig>::default(), bytes(head, evs));
        assert!(r.is_err(), "the injected stop");
        assert!(
            marker(&sm).is_some(),
            "the marker stays for restart recovery"
        );
        // A build must refuse with the restart message, never return a snapshot.
        match sm.build() {
            Ok(_) => panic!("a build ran on a half-installed state"),
            Err(e) => assert!(e.to_string().contains("restart"), "{e}"),
        }
        let rt = tokio::runtime::Runtime::new().unwrap();
        assert!(
            rt.block_on(sm.try_create_snapshot_builder(true)).is_none(),
            "a forced build is declined too"
        );
        // A second install is refused as well, before it touches the directory.
        let again = sm.install(
            SnapshotMetaOf::<TypeConfig>::default(),
            bytes(head, snapshot().1),
        );
        assert!(again.is_err());
    }

    #[test]
    fn stopped_after_the_events_went_in_the_install_is_finished_at_restart() {
        let _turn = INSTALL_TURN.lock().unwrap_or_else(|e| e.into_inner());
        let t = tempfile::tempdir().unwrap();
        let d = dir(t.path());
        let (_, sm) = open(
            &t.path().join("raft.redb"),
            d.clone(),
            1,
            Arc::new(Access::new(1)),
            None,
        )
        .unwrap();
        let (head, evs) = snapshot();

        FAIL_AFTER_IMPORT.store(true, Ordering::SeqCst);
        let r = sm.install(SnapshotMetaOf::<TypeConfig>::default(), bytes(head, evs));
        FAIL_AFTER_IMPORT.store(false, Ordering::SeqCst);
        assert!(r.is_err(), "the injected stop");
        assert_eq!(d.store().head().unwrap(), head, "the events are in");
        assert!(marker(&sm).is_some(), "but the install isn't recorded");

        drop(sm);
        let (_, sm) = open(
            &t.path().join("raft.redb"),
            d.clone(),
            1,
            Arc::new(Access::new(1)),
            None,
        )
        .expect("restarts");
        assert!(marker(&sm).is_none());
        let a: Applied = get_meta(&sm.db, "applied").unwrap().unwrap();
        assert_eq!(a.head, head, "recorded as installed");
        let rec: SnapshotRecord = get_meta(&sm.db, "snapshot").unwrap().unwrap();
        assert_eq!(rec.head, head);
    }

    #[test]
    fn a_batch_the_store_refuses_leaves_a_clean_restart_or_a_clear_refusal() {
        let _turn = INSTALL_TURN.lock().unwrap_or_else(|e| e.into_inner());
        let t = tempfile::tempdir().unwrap();
        let d = dir(t.path());
        let (_, sm) = open(
            &t.path().join("raft.redb"),
            d.clone(),
            1,
            Arc::new(Access::new(1)),
            None,
        )
        .unwrap();
        let (head, evs) = snapshot();
        // The same event twice: the store takes the first and refuses the second.
        let bad = vec![evs[0].clone(), evs[0].clone()];
        assert!(
            sm.install(SnapshotMetaOf::<TypeConfig>::default(), bytes(head, bad))
                .is_err()
        );
        drop(sm);
        let reopened = open(
            &t.path().join("raft.redb"),
            d.clone(),
            1,
            Arc::new(Access::new(1)),
            None,
        );
        if d.store().head().unwrap() == 0 {
            // An atomic store (`import_batch` in one transaction): nothing went in, so the
            // marker is gone and the member restarts; the leader sends the snapshot again.
            let (_, sm) = reopened.expect("restarts");
            assert!(marker(&sm).is_none());
        } else {
            // A store that imports one by one kept the first event: neither state, so refuse
            // and say how to recover.
            let e = reopened.err().expect("must refuse to start");
            assert!(e.contains("talaan cluster remove 1"), "{e}");
            assert!(e.contains("empty data directory"), "{e}");
        }
    }

    /// The three ways `recover` finds an interrupted install, set up directly (the atomic store
    /// never leaves a partial directory, so the refusal needs one made by hand).
    #[test]
    fn recover_forgets_finishes_or_refuses_an_interrupted_install() {
        let _turn = INSTALL_TURN.lock().unwrap_or_else(|e| e.into_inner());
        let (head, evs) = snapshot();
        let mark = |sm: &StateMachine, from, target| {
            put_meta(
                &sm.db,
                "installing",
                &Installing {
                    revoked: BTreeSet::new(),
                    removed: BTreeSet::new(),
                    meta: SnapshotMetaOf::<TypeConfig>::default(),
                    from_head: from,
                    target_head: target,
                    compacted_before: 0,
                },
            )
            .unwrap()
        };

        // None of it went in: forgotten, and the member starts.
        let t = tempfile::tempdir().unwrap();
        let d = dir(t.path());
        let (_, sm) = open(
            &t.path().join("raft.redb"),
            d.clone(),
            1,
            Arc::new(Access::new(1)),
            None,
        )
        .unwrap();
        mark(&sm, 0, head);
        drop(sm);
        let (_, sm) = open(
            &t.path().join("raft.redb"),
            d.clone(),
            1,
            Arc::new(Access::new(1)),
            None,
        )
        .expect("starts");
        assert!(marker(&sm).is_none(), "forgotten");
        assert_eq!(d.store().head().unwrap(), 0);

        // Part of it went in (a store that imports one by one): refuses, and says what to do.
        let t = tempfile::tempdir().unwrap();
        let d = dir(t.path());
        let (_, sm) = open(
            &t.path().join("raft.redb"),
            d.clone(),
            1,
            Arc::new(Access::new(1)),
            None,
        )
        .unwrap();
        mark(&sm, 0, head);
        d.store().import(&evs[0]).unwrap();
        drop(sm);
        let e = open(
            &t.path().join("raft.redb"),
            d.clone(),
            1,
            Arc::new(Access::new(1)),
            None,
        )
        .err()
        .expect("refuses");
        assert!(
            e.contains("On a healthy member run `talaan cluster remove 1`"),
            "{e}"
        );
        assert!(e.contains("new id"), "{e}");

        // An empty install (already at the snapshot's head) interrupted: finished.
        let t = tempfile::tempdir().unwrap();
        let d = dir(t.path());
        let (_, sm) = open(
            &t.path().join("raft.redb"),
            d.clone(),
            1,
            Arc::new(Access::new(1)),
            None,
        )
        .unwrap();
        mark(&sm, 0, 0);
        drop(sm);
        let (_, sm) = open(
            &t.path().join("raft.redb"),
            d.clone(),
            1,
            Arc::new(Access::new(1)),
            None,
        )
        .expect("starts");
        assert!(marker(&sm).is_none());
    }

    /// A snapshot whose events stop short of its head (or skip one) isn't installed at all.
    #[test]
    fn a_short_or_gapped_snapshot_is_refused_and_leaves_nothing() {
        let _turn = INSTALL_TURN.lock().unwrap_or_else(|e| e.into_inner());
        let (head, evs) = snapshot();
        for bad in [
            evs[..evs.len() - 1].to_vec(),
            [&evs[..1], &evs[2..]].concat(),
        ] {
            let t = tempfile::tempdir().unwrap();
            let d = dir(t.path());
            let (_, sm) = open(
                &t.path().join("raft.redb"),
                d.clone(),
                1,
                Arc::new(Access::new(1)),
                None,
            )
            .unwrap();
            let e = sm
                .install(SnapshotMetaOf::<TypeConfig>::default(), bytes(head, bad))
                .unwrap_err();
            assert!(e.to_string().contains("doesn't continue"), "{e}");
            assert_eq!(d.store().head().unwrap(), 0, "nothing imported");
            assert!(marker(&sm).is_none(), "no marker left");
        }
    }

    #[test]
    fn a_normal_install_leaves_no_marker() {
        let _turn = INSTALL_TURN.lock().unwrap_or_else(|e| e.into_inner());
        let t = tempfile::tempdir().unwrap();
        let d = dir(t.path());
        let (_, sm) = open(
            &t.path().join("raft.redb"),
            d.clone(),
            1,
            Arc::new(Access::new(1)),
            None,
        )
        .unwrap();
        let (head, evs) = snapshot();
        sm.install(SnapshotMetaOf::<TypeConfig>::default(), bytes(head, evs))
            .unwrap();
        assert!(marker(&sm).is_none());
        let a: Applied = get_meta(&sm.db, "applied").unwrap().unwrap();
        assert_eq!(a.head, head);
    }
}

#[cfg(test)]
mod golden {
    //! Bytes a 0.7.1 member wrote, captured from the v0.6.0 tag with openraft 0.10.2 (see
    //! testdata/v0.6.0/README.md). Rev 5 must read them and write the same bytes for the same content.
    use super::*;
    use crate::{Compact, Revoke};
    use openraft::alias::EntryOf;

    openraft::declare_raft_types!(
        /// The 0.7.1 type config: the entry payload is a bare Batch.
        OldTypeConfig:
            D = crate::Batch,
            R = Vec<DirectoryEvent>,
            Node = crate::Member,
            LeaderId = openraft::impls::leader_id_std::LeaderId<Self::Term, Self::NodeId>,
    );

    type OldEntry = EntryOf<OldTypeConfig>;

    const LOG_ENTRIES: [&[u8]; 8] = [
        include_bytes!("../testdata/v0.6.0/log_000_v071.json"),
        include_bytes!("../testdata/v0.6.0/log_001_v071.json"),
        include_bytes!("../testdata/v0.6.0/log_002_v071.json"),
        include_bytes!("../testdata/v0.6.0/log_003_v071.json"),
        include_bytes!("../testdata/v0.6.0/log_004_v071.json"),
        include_bytes!("../testdata/v0.6.0/log_005_v071.json"),
        include_bytes!("../testdata/v0.6.0/log_006_v071.json"),
        include_bytes!("../testdata/v0.6.0/log_007_v071.json"),
    ];

    #[test]
    fn golden_log_entries_decode_and_reencode_to_the_same_bytes() {
        for bytes in LOG_ENTRIES {
            let e: EntryOf<TypeConfig> = serde_json::from_slice(bytes).unwrap();
            assert_eq!(serde_json::to_vec(&e).unwrap(), bytes);
        }
        let normal = serde_json::from_slice::<EntryOf<TypeConfig>>(LOG_ENTRIES[2]).unwrap();
        assert!(matches!(
            normal.payload,
            EntryPayload::Normal(Entry::Events(_))
        ));
    }

    #[test]
    fn new_events_entries_decode_with_the_071_payload_type() {
        // Encode a 0.7.1 batch with the current type, then read those bytes with the 0.7.1 type:
        // the decoded batch must be the same.
        for bytes in LOG_ENTRIES {
            let e: EntryOf<TypeConfig> = serde_json::from_slice(bytes).unwrap();
            let EntryPayload::Normal(Entry::Events(batch)) = &e.payload else {
                continue;
            };
            let encoded = serde_json::to_vec(&e).unwrap();
            let old: OldEntry = serde_json::from_slice(&encoded).unwrap();
            let EntryPayload::Normal(old_batch) = old.payload else {
                panic!("payload changed")
            };
            assert_eq!(old_batch, *batch);
        }
    }

    #[test]
    fn revoke_entry_bytes_are_refused_by_the_071_payload_type() {
        let revoke = br#"{"log_id":{"leader_id":1,"index":8},"payload":{"Normal":{"revoke":7}}}"#;
        // Written by the current code, byte for byte.
        let e = EntryOf::<TypeConfig> {
            log_id: serde_json::from_slice::<EntryOf<TypeConfig>>(revoke)
                .unwrap()
                .log_id,
            payload: EntryPayload::Normal(Entry::Revoke(Revoke { revoke: 7 })),
        };
        assert_eq!(serde_json::to_vec(&e).unwrap(), revoke);
        // A 0.7.1 reader expects a batch array here, so the object is an error, not a skipped entry.
        assert!(serde_json::from_slice::<OldEntry>(revoke).is_err());
    }

    #[test]
    fn compact_entry_bytes_are_refused_by_the_071_payload_type() {
        let compact = br#"{"log_id":{"leader_id":1,"index":9},"payload":{"Normal":{"compact":{"before":7}}}}"#;
        let e = EntryOf::<TypeConfig> {
            log_id: serde_json::from_slice::<EntryOf<TypeConfig>>(compact)
                .unwrap()
                .log_id,
            payload: EntryPayload::Normal(Entry::Compact(Compact::before(7))),
        };
        assert_eq!(serde_json::to_vec(&e).unwrap(), compact);
        // Neither a Revoke nor a Batch reader takes it: the object is an error for a 0.7.1 member.
        assert!(serde_json::from_slice::<OldEntry>(compact).is_err());
        let back = serde_json::from_slice::<EntryOf<TypeConfig>>(compact).unwrap();
        assert!(matches!(
            back.payload,
            EntryPayload::Normal(Entry::Compact(_))
        ));
    }

    /// The 0.7.1 snapshot body, copied from the v0.6.0 tag (`SnapshotData { head, events }`, no
    /// `deny_unknown_fields`). A format 3 body must not read as it.
    #[derive(Deserialize)]
    struct OldSnapshotData {
        #[allow(dead_code)]
        head: u64,
        #[allow(dead_code)]
        events: Vec<DirectoryEvent>,
    }

    #[test]
    fn format_three_is_refused_by_the_071_reader() {
        let body = encode(7, 3, 2, &BTreeSet::from([7]), &BTreeSet::new(), vec![]).unwrap();
        let text = String::from_utf8(body.clone()).unwrap();
        assert!(
            text.contains(r#""format":3"#) && text.contains(r#""compacted_before":2"#),
            "{text}"
        );
        assert!(
            serde_json::from_slice::<OldSnapshotData>(&body).is_err(),
            "a 0.7.1 member must refuse a format 3 body: {text}"
        );
    }

    #[test]
    fn the_writer_reproduces_the_071_snapshot_bytes_at_format_one() {
        let bytes = include_bytes!("../testdata/v0.6.0/snapshot_data_v071.json");
        let d: SnapshotData = serde_json::from_slice(bytes).unwrap();
        let format = snapshot_format(!d.revoked.is_empty(), false);
        assert_eq!(format, 1);
        assert_eq!(
            encode(d.head, format, 0, &d.revoked, &BTreeSet::new(), d.events).unwrap(),
            bytes
        );
    }

    #[test]
    fn golden_snapshot_is_format_one_and_reencodes_to_the_same_bytes() {
        let bytes = include_bytes!("../testdata/v0.6.0/snapshot_data_v071.json");
        let data: SnapshotData = serde_json::from_slice(bytes).unwrap();
        assert_eq!(data.format, 1);
        assert!(data.revoked.is_empty());
        assert_eq!(serde_json::to_vec(&data).unwrap(), bytes);
    }

    #[test]
    fn format_two_round_trips_and_unknown_formats_are_refused() {
        let data = SnapshotData {
            head: 3,
            events: vec![],
            format: 2,
            revoked: BTreeSet::from([7]),
            removed: BTreeSet::new(),
        };
        let json = serde_json::to_string(&data).unwrap();
        assert!(json.contains(r#""format":2"#) && json.contains(r#""revoked":[7]"#));
        let back: SnapshotData = serde_json::from_str(&json).unwrap();
        assert_eq!((back.format, back.revoked), (2, BTreeSet::from([7])));
        assert!(check_format(1).is_ok() && check_format(2).is_ok());
        assert!(check_format(3).is_ok() && check_format(4).is_err() && check_format(0).is_err());
    }

    #[test]
    fn golden_071_status_reads_with_no_release() {
        let st: crate::Status =
            serde_json::from_slice(include_bytes!("../testdata/v0.6.0/status_v071.json")).unwrap();
        assert_eq!((st.id, st.leader), (1, Some(1)));
        assert_eq!(
            st.release, None,
            "a 0.7.1 member reports no release, so the gate counts it as old"
        );
    }

    #[test]
    fn golden_applied_record_reads_with_an_empty_revoked_set() {
        let a: Applied =
            serde_json::from_slice(include_bytes!("../testdata/v0.6.0/meta_applied_v071.json"))
                .unwrap();
        assert_eq!(a.head, 6);
        assert!(a.revoked.is_empty());
    }
}

#[cfg(test)]
mod gate_tests {
    //! A policy snapshot that would carry a Revoke waits for the version gate; a forced one never
    //! waits. The builder says so with `None`, never with an error.
    use super::*;
    use crate::Member;
    use openraft::Membership;
    use std::collections::BTreeMap;

    fn member() -> Member {
        Member {
            raft_url: "local://x".into(),
            ldap_url: "ldap://x:389".into(),
            api_url: String::new(),

            spki: None,
        }
    }

    /// A bound key survives the persisted state: the `Applied` record keeps each member's pin through a
    /// store reopen. This writes the record directly (it does not run `finish_install`, which a snapshot
    /// install would call); the install-to-gate path is not covered here (see the notes).
    #[tokio::test]
    async fn a_bound_key_survives_the_persisted_state() {
        let t = tempfile::tempdir().unwrap();
        let access = Arc::new(Access::new(1));
        access.set_release("0.7.0", "0.7.0");
        let pin = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string();
        let bound = Member {
            spki: Some(pin.clone()),
            ..member()
        };
        let membership = StoredMembershipOf::<TypeConfig>::new(
            None,
            Membership::new(
                vec![BTreeSet::from([1])],
                BTreeMap::from([(1, member()), (2, bound)]),
            )
            .unwrap(),
        );
        let applied = Applied {
            log_id: None,
            membership,
            head: 0,
            revoked: BTreeSet::new(),
            removed: BTreeSet::new(),
        };
        let store = || talaan_store_redb::RedbStore::open(&t.path().join("talaan.redb")).unwrap();
        let d = || {
            Arc::new(
                Directory::new(Arc::new(store()), vec![], "dc=x", "cn=admin,dc=x", "pw").unwrap(),
            )
        };
        {
            let (_log, sm) =
                open(&t.path().join("raft.redb"), d(), 1, access.clone(), None).unwrap();
            put_meta(&sm.db, "applied", &applied).unwrap();
        }
        let (_log, sm) = open(&t.path().join("raft.redb"), d(), 1, access.clone(), None).unwrap();
        let back: Applied = get_meta(&sm.db, "applied").unwrap().unwrap();
        assert_eq!(
            back.membership
                .membership()
                .get_node(&2)
                .unwrap()
                .spki
                .as_deref(),
            Some(pin.as_str())
        );
        assert_eq!(
            back.membership.membership().get_node(&1).unwrap().spki,
            None
        );
    }

    #[tokio::test]
    async fn a_policy_build_with_a_revoke_waits_for_the_gate() {
        let t = tempfile::tempdir().unwrap();
        let store = talaan_store_redb::RedbStore::open(&t.path().join("talaan.redb")).unwrap();
        let d = Arc::new(
            Directory::new(Arc::new(store), vec![], "dc=x", "cn=admin,dc=x", "pw").unwrap(),
        );
        let access = Arc::new(Access::new(1));
        access.set_release("0.7.0", "0.7.0");
        let (_log, mut sm) = open(&t.path().join("raft.redb"), d, 1, access.clone(), None).unwrap();

        // Committed state: members 1 and 2, and a Revoke of 7 applied.
        let membership = StoredMembershipOf::<TypeConfig>::new(
            None,
            Membership::new(
                vec![BTreeSet::from([1])],
                BTreeMap::from([(1, member()), (2, member())]),
            )
            .unwrap(),
        );
        let applied = Applied {
            log_id: None,
            membership,
            head: 0,
            revoked: BTreeSet::from([7]),
            removed: BTreeSet::new(),
        };
        put_meta(&sm.db, "applied", &applied).unwrap();
        access.add_revoked(7);

        // Member 2 has reported no release: its format-2 snapshot waits.
        assert!(sm.try_create_snapshot_builder(false).await.is_none());
        // A forced build (a follower needs a snapshot now) runs anyway.
        assert!(sm.try_create_snapshot_builder(true).await.is_some());
        // Once member 2 is known to be new enough, the policy build runs.
        access.observe_release(2, Some("0.7.0".into()));
        // A poll that reaches member 2 records its answer too (see `poll_releases`).
        access.observe_answer(2, Some("0.7.0".into()), true);
        assert!(sm.try_create_snapshot_builder(false).await.is_some());
    }
}

#[cfg(test)]
mod cut_tests {
    //! A leader's cut and its format-3 snapshot, what a member does with one, and what serving
    //! returns. The store does the compaction (talaan-store-redb `compact`); these tests check what
    //! Raft carries around it.
    use super::*;
    use crate::Member;
    use openraft::Membership;
    use openraft::vote::RaftLeaderId;
    use std::collections::BTreeMap;
    use talaan_core::{Entry, EntryStore, EventKind, PendingEvent};
    use talaan_store_redb::RedbStore;

    /// The store as the compactor a caller wires in.
    struct Cut(Arc<RedbStore>);

    impl Compactor for Cut {
        fn compact(&self, before: u64) -> io::Result<u64> {
            self.0.compact(before).map_err(ioe)
        }
        fn compacted_scanned(&self) -> io::Result<u64> {
            self.0.compacted_scanned().map_err(ioe)
        }
    }

    /// A compactor whose scan point never moves: the case a step must refuse, not loop on.
    struct Stuck;

    impl Compactor for Stuck {
        fn compact(&self, _: u64) -> io::Result<u64> {
            Ok(0)
        }
        fn compacted_scanned(&self) -> io::Result<u64> {
            Ok(0)
        }
    }

    /// A valid history over five DNs: adds, modifies and deletes, so the kept set is not trivial.
    fn history(n: usize) -> Vec<PendingEvent> {
        let mut live = [false; 5];
        (0..n)
            .map(|i| {
                let t = i % 5;
                let dn = format!("uid=u{t},dc=x");
                let kind = if !live[t] {
                    live[t] = true;
                    EventKind::Added
                } else if i % 7 == 6 {
                    live[t] = false;
                    EventKind::Deleted
                } else {
                    EventKind::Modified
                };
                let mail = format!("m{}", i % 3);
                PendingEvent {
                    at_ms: 1_000 + i as u64,
                    actor: "cn=admin".into(),
                    dn: dn.clone(),
                    kind,
                    entry: (kind != EventKind::Deleted).then(|| {
                        Entry::new(dn.clone())
                            .with("mail", &[mail.as_str()])
                            .with("objectClass", &["person"])
                    }),
                    from: None,
                }
            })
            .collect()
    }

    /// A member in `root`: its store, and its state machine over that store with `compactor`.
    fn open_member(
        root: &Path,
        store: &Arc<RedbStore>,
        compactor: Option<Arc<dyn Compactor>>,
        access: Arc<Access>,
    ) -> StateMachine {
        let dir =
            Arc::new(Directory::new(store.clone(), vec![], "dc=x", "cn=admin,dc=x", "pw").unwrap());
        let (_, sm) = open(&root.join("raft.redb"), dir, 1, access, compactor).unwrap();
        sm
    }

    /// An empty member in a new directory: its store and state machine (with a compactor).
    fn fresh(root: &Path) -> (Arc<RedbStore>, StateMachine) {
        std::fs::create_dir_all(root).unwrap();
        let store = Arc::new(RedbStore::open(&root.join("talaan.redb")).unwrap());
        let sm = open_member(
            root,
            &store,
            Some(Arc::new(Cut(store.clone()))),
            Arc::new(Access::new(1)),
        );
        (store, sm)
    }

    /// One report the state machine made (see `Observer`).
    #[derive(Debug, PartialEq)]
    enum Call {
        Apply(String, f64),
        Wait(String, f64),
        Hold(String, f64),
        Build(f64, usize),
        BuildFailed(f64),
    }

    #[derive(Default)]
    struct Recorder(std::sync::Mutex<Vec<Call>>);

    impl Recorder {
        fn take(&self) -> Vec<Call> {
            std::mem::take(&mut *self.0.lock().unwrap())
        }
    }

    impl Observer for Recorder {
        fn apply(&self, kind: &str, seconds: f64) {
            self.0
                .lock()
                .unwrap()
                .push(Call::Apply(kind.into(), seconds));
        }
        fn lock_wait(&self, op: &str, seconds: f64) {
            self.0.lock().unwrap().push(Call::Wait(op.into(), seconds));
        }
        fn lock_hold(&self, section: &str, seconds: f64) {
            self.0
                .lock()
                .unwrap()
                .push(Call::Hold(section.into(), seconds));
        }
        fn snapshot_build(&self, seconds: f64, body_bytes: usize) {
            self.0
                .lock()
                .unwrap()
                .push(Call::Build(seconds, body_bytes));
        }
        fn snapshot_build_failed(&self, seconds: f64) {
            self.0.lock().unwrap().push(Call::BuildFailed(seconds));
        }
    }

    /// `fresh`, with the state machine reporting to a recorder.
    fn observed(root: &Path) -> (Arc<RedbStore>, StateMachine, Arc<Recorder>) {
        std::fs::create_dir_all(root).unwrap();
        let store = Arc::new(RedbStore::open(&root.join("talaan.redb")).unwrap());
        let dir =
            Arc::new(Directory::new(store.clone(), vec![], "dc=x", "cn=admin,dc=x", "pw").unwrap());
        let rec = Arc::new(Recorder::default());
        let (_, sm) = open_observed(
            &root.join("raft.redb"),
            dir,
            1,
            Arc::new(Access::new(1)),
            Some(Arc::new(Cut(store.clone()))),
            rec.clone(),
        )
        .unwrap();
        (store, sm, rec)
    }

    #[test]
    fn a_build_reports_its_time_its_body_and_its_final_lock() {
        let t = tempfile::tempdir().unwrap();
        let (store, sm, rec) = observed(t.path());
        store.commit_batch(history(10)).unwrap();
        set_applied(&sm, 10);
        rec.take();
        let snap = sm.build().unwrap();
        let calls = rec.take();
        let bytes = snap.snapshot.get_ref().len();
        let Some(&Call::Build(secs, reported)) =
            calls.iter().find(|c| matches!(c, Call::Build(..)))
        else {
            panic!("no snapshot_build report: {calls:?}");
        };
        assert_eq!(reported, bytes);
        assert!(bytes > 0 && secs >= 0.0);
        calls_wait(&calls, "build_final");
        let hold = calls_hold(&calls, "build_final").expect("build_final hold reported");
        assert!(hold <= secs, "the final hold is inside the build");
    }

    /// The seconds of the one `Wait` for `op`.
    fn calls_wait(calls: &[Call], op: &str) -> f64 {
        calls
            .iter()
            .find_map(|c| match c {
                Call::Wait(o, s) if o == op => Some(*s),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no lock_wait for {op}: {calls:?}"))
    }

    /// The seconds of the one `Hold` for `section`, if reported.
    fn calls_hold(calls: &[Call], section: &str) -> Option<f64> {
        calls.iter().find_map(|c| match c {
            Call::Hold(s, secs) if s == section => Some(*secs),
            _ => None,
        })
    }

    #[test]
    fn a_failed_build_reports_its_time_and_no_body() {
        let t = tempfile::tempdir().unwrap();
        let (store, sm, rec) = observed(t.path());
        store.commit_batch(history(10)).unwrap();
        set_applied(&sm, 10);
        // A poisoned install makes every build refuse before it reads anything.
        sm.poisoned.store(true, std::sync::atomic::Ordering::SeqCst);
        rec.take();
        assert!(sm.build().is_err());
        let calls = rec.take();
        assert!(
            calls
                .iter()
                .any(|c| matches!(c, Call::BuildFailed(s) if *s >= 0.0)),
            "no snapshot_build_failed report: {calls:?}"
        );
        assert!(
            !calls.iter().any(|c| matches!(c, Call::Build(..))),
            "a failed build reports no body: {calls:?}"
        );
    }

    #[test]
    fn a_slow_body_write_is_build_time_not_final_lock_hold() {
        // The body is written before the lock is taken for the record swap (0.7.2), so a slow
        // write shows in the build's seconds and not in the final hold.
        let t = tempfile::tempdir().unwrap();
        let (store, sm, rec) = observed(t.path());
        store.commit_batch(history(10)).unwrap();
        set_applied(&sm, 10);
        let pause = std::time::Duration::from_millis(300);
        *sm.body_hook.lock().unwrap() = Some(Box::new(move || std::thread::sleep(pause)));
        rec.take();
        sm.build().unwrap();
        let calls = rec.take();
        let Some(&Call::Build(secs, _)) = calls.iter().find(|c| matches!(c, Call::Build(..)))
        else {
            panic!("no snapshot_build report: {calls:?}");
        };
        assert!(secs >= 0.3, "build took {secs}");
        let hold = calls_hold(&calls, "build_final").expect("build_final hold reported");
        assert!(hold < 0.15, "final hold {hold} includes the body write");
    }

    #[test]
    fn applies_report_kind_wait_and_hold() {
        let t = tempfile::tempdir().unwrap();
        let (store, sm, rec) = observed(t.path());
        store.commit_batch(history(30)).unwrap();
        rec.take();
        sm.commit_applied(None, Applied::default()).unwrap();
        sm.commit_applied(Some(25), Applied::default()).unwrap();
        let calls = rec.take();
        let kinds: Vec<&str> = calls
            .iter()
            .filter_map(|c| match c {
                Call::Apply(k, _) => Some(k.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(kinds, ["events", "compact"]);
        calls_wait(&calls, "apply");
        let compact_wait = calls_wait(&calls, "compact");
        assert!(compact_wait >= 0.0);
        let hold = calls_hold(&calls, "compact").expect("compact hold reported");
        assert!(
            calls_hold(&calls, "apply").is_none(),
            "events applies report no hold"
        );
        let compact_apply = calls
            .iter()
            .find_map(|c| match c {
                Call::Apply(k, s) if k == "compact" => Some(*s),
                _ => None,
            })
            .unwrap();
        assert!(compact_apply >= hold, "an apply includes its hold");
    }

    #[test]
    fn an_apply_waiting_on_the_lock_reports_the_wait() {
        let t = tempfile::tempdir().unwrap();
        let (_store, sm, rec) = observed(t.path());
        let lock = sm.lock.clone();
        let (taken_tx, taken_rx) = std::sync::mpsc::channel::<()>();
        rec.take();
        std::thread::scope(|s| {
            s.spawn(move || {
                let _g = lock_guard(&lock);
                taken_tx.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(200));
            });
            taken_rx.recv().unwrap();
            sm.commit_applied(None, Applied::default()).unwrap();
        });
        let calls = rec.take();
        assert!(calls_wait(&calls, "apply") >= 0.15, "{calls:?}");
    }

    /// Record `head` as this member's applied position (what a Raft apply would have written).
    fn set_applied(sm: &StateMachine, head: u64) {
        put_meta(
            &sm.db,
            "applied",
            &Applied {
                log_id: None,
                membership: Default::default(),
                head,
                revoked: BTreeSet::new(),
                removed: BTreeSet::new(),
            },
        )
        .unwrap();
    }

    fn body_of(sm: &StateMachine) -> Vec<u8> {
        sm.read_snapshot().unwrap().unwrap().1
    }

    /// The events a store holds, as a comparable value.
    fn kept(s: &RedbStore) -> Vec<DirectoryEvent> {
        s.events_after(0, usize::MAX).unwrap()
    }

    #[test]
    fn a_format_three_install_matches_the_leader() {
        let _turn = INSTALL_TURN.lock().unwrap_or_else(|e| e.into_inner());
        let evs = history(40);
        let head = evs.len() as u64;
        for cut in [1, 6, 17, head, head + 1] {
            for have in [0, 9, head] {
                let t = tempfile::tempdir().unwrap();
                // The leader: the whole history, compacted to the cut, and a snapshot of it.
                let (ls, lsm) = fresh(&t.path().join("leader"));
                ls.commit_batch(evs.clone()).unwrap();
                set_applied(&lsm, head);
                let full = kept(&ls);
                ls.compact(cut).unwrap();
                let snap = lsm.build().unwrap();
                let bytes = snap.snapshot.get_ref().clone();
                let d = decode(&bytes).unwrap();
                assert_eq!(d.format, 3, "cut {cut}");
                assert_eq!(d.compacted_before, cut.min(head + 1), "cut {cut}");

                // A follower that already has the history up to `have`, then installs the snapshot.
                let (fs, fsm) = fresh(&t.path().join("follower"));
                if have > 0 {
                    fs.import_batch(&full[..have as usize]).unwrap();
                    set_applied(&fsm, have);
                }
                fsm.install(
                    SnapshotMetaOf::<TypeConfig>::default(),
                    Cursor::new(bytes.clone()),
                )
                .unwrap_or_else(|e| panic!("cut {cut}, have {have}: {e}"));

                let what = format!("cut {cut}, have {have}");
                assert_eq!(kept(&fs), kept(&ls), "{what}: the same kept rows");
                assert_eq!(
                    fs.compacted_scanned().unwrap(),
                    ls.compacted_scanned().unwrap(),
                    "{what}"
                );
                assert_eq!(
                    fs.compacted_before().unwrap(),
                    ls.compacted_before().unwrap(),
                    "{what}"
                );
                for s in cut.min(head).max(1)..=head {
                    assert_eq!(
                        fs.entries_at(s).unwrap(),
                        ls.entries_at(s).unwrap(),
                        "{what}: entries_at({s})"
                    );
                }
                assert!(
                    meta_bytes(&fsm.db, "installing").unwrap().is_none(),
                    "{what}: no marker"
                );
                assert_eq!(
                    body_of(&fsm),
                    bytes,
                    "{what}: the installed bytes are stored"
                );
            }
        }
    }

    #[test]
    fn a_member_refuses_a_snapshot_its_state_cannot_take() {
        let _turn = INSTALL_TURN.lock().unwrap_or_else(|e| e.into_inner());
        let evs = history(30);
        let head = evs.len() as u64;
        let t = tempfile::tempdir().unwrap();
        let (ls, lsm) = fresh(&t.path().join("leader"));
        ls.commit_batch(evs).unwrap();
        set_applied(&lsm, head);
        let events = kept(&ls);
        let refused = |sm: &StateMachine, bytes: Vec<u8>, why: &str| {
            let e = sm
                .install(SnapshotMetaOf::<TypeConfig>::default(), Cursor::new(bytes))
                .expect_err(why)
                .to_string();
            assert!(e.contains(why), "{e}");
            assert!(
                meta_bytes(&sm.db, "installing").unwrap().is_none(),
                "no marker left: {why}"
            );
        };

        // A compacted member cannot take a format 1 snapshot (it has no cut to describe).
        let (fs, fsm) = fresh(&t.path().join("compacted"));
        fs.import_batch(&events).unwrap();
        set_applied(&fsm, head);
        fs.compact(5).unwrap();
        let f1 = encode(
            head,
            1,
            0,
            &BTreeSet::new(),
            &BTreeSet::new(),
            events.clone(),
        )
        .unwrap();
        refused(&fsm, f1, "refusing a format 1 snapshot");

        // A cut of 0, or a cut past head + 1, is not a format 3 snapshot this member accepts.
        let (_, zero) = fresh(&t.path().join("zero"));
        let c0 = encode(
            head,
            3,
            0,
            &BTreeSet::new(),
            &BTreeSet::new(),
            events.clone(),
        )
        .unwrap();
        refused(&zero, c0, "is not one this member accepts");
        let (_, far) = fresh(&t.path().join("far"));
        let past = encode(
            head,
            3,
            head + 2,
            &BTreeSet::new(),
            &BTreeSet::new(),
            events.clone(),
        )
        .unwrap();
        refused(&far, past, "is not one this member accepts");

        // A member already past the cut refuses it.
        let (ahead_store, ahead_sm) = fresh(&t.path().join("ahead2"));
        ahead_store.import_batch(&events).unwrap();
        set_applied(&ahead_sm, head);
        ahead_store.compact(12).unwrap();
        let behind = encode(
            head,
            3,
            6,
            &BTreeSet::new(),
            &BTreeSet::new(),
            events.clone(),
        )
        .unwrap();
        refused(&ahead_sm, behind, "is behind this member's scan point");

        // The events must be the cut's kept rows: a row at or above the cut missing is refused.
        let (_, gap) = fresh(&t.path().join("gap"));
        let mut short = events.clone();
        short.retain(|e| e.seq != head);
        let torn = encode(head, 3, 3, &BTreeSet::new(), &BTreeSet::new(), short).unwrap();
        refused(&gap, torn, "do not match its cut");
    }

    #[test]
    fn a_step_that_moves_nothing_is_an_error_not_a_hang() {
        let _turn = INSTALL_TURN.lock().unwrap_or_else(|e| e.into_inner());
        let evs = history(20);
        let head = evs.len() as u64;
        let t = tempfile::tempdir().unwrap();
        let (ls, lsm) = fresh(&t.path().join("leader"));
        ls.commit_batch(evs).unwrap();
        set_applied(&lsm, head);
        ls.compact(5).unwrap();
        let bytes = lsm.build().unwrap().snapshot.get_ref().clone();

        let root = t.path().join("stuck");
        std::fs::create_dir_all(&root).unwrap();
        let store = Arc::new(RedbStore::open(&root.join("talaan.redb")).unwrap());
        let sm = open_member(
            &root,
            &store,
            Some(Arc::new(Stuck)),
            Arc::new(Access::new(1)),
        );
        let e = sm
            .install(SnapshotMetaOf::<TypeConfig>::default(), Cursor::new(bytes))
            .expect_err("a store that never advances must fail the install")
            .to_string();
        assert!(e.contains("made no progress"), "{e}");
    }

    #[test]
    fn serving_returns_the_stored_bytes_until_the_next_build() {
        let evs = history(30);
        let head = evs.len() as u64;
        let t = tempfile::tempdir().unwrap();
        let (ls, lsm) = fresh(&t.path().join("leader"));
        ls.commit_batch(evs).unwrap();
        set_applied(&lsm, head);
        let before_cut = lsm.build().unwrap().snapshot.get_ref().clone();
        assert_eq!(
            decode(&before_cut).unwrap().format,
            1,
            "nothing compacted yet"
        );

        ls.compact(10).unwrap();
        // The directory changed; the served snapshot is still the stored one, byte for byte.
        assert_eq!(body_of(&lsm), before_cut, "serving never rebuilds");

        let after_cut = lsm.build().unwrap().snapshot.get_ref().clone();
        let d = decode(&after_cut).unwrap();
        assert_eq!((d.format, d.compacted_before), (3, 10));
        assert_eq!(
            body_of(&lsm),
            after_cut,
            "the next build replaces the stored bytes"
        );
    }

    /// A log id at `index`, the shape `Applied` carries.
    fn lid(index: u64) -> LogIdOf<TypeConfig> {
        openraft::LogId::new(
            openraft::impls::leader_id_std::LeaderId::new(1, 1).to_committed(),
            index,
        )
    }

    #[test]
    fn a_pre_cut_snapshot_sits_below_the_cut() {
        // Documents the ordering the liveness argument relies on; it does not prove liveness. A
        // stored pre-cut snapshot (index X) is served until a build replaces it. Its index is below
        // the cut's Compact index C, and a member that has applied the cut is at C or later.
        let t = tempfile::tempdir().unwrap();
        let (store, sm) = fresh(t.path());
        store.commit_batch(history(30)).unwrap();
        let applied = |index: u64| Applied {
            log_id: Some(lid(index)),
            membership: Default::default(),
            head: 30,
            revoked: BTreeSet::new(),
            removed: BTreeSet::new(),
        };
        put_meta(&sm.db, "applied", &applied(30)).unwrap();
        sm.build().unwrap();
        assert_eq!(
            decode(&body_of(&sm)).unwrap().format,
            1,
            "stored before the cut"
        );
        let stored = get_meta::<SnapshotRecord>(&sm.db, "snapshot")
            .unwrap()
            .unwrap();
        assert_eq!(stored.meta.last_log_id, Some(lid(30)));

        // The cut is applied at index 31: the stored snapshot is now pre-cut and below the cut.
        store.compact(10).unwrap();
        put_meta(&sm.db, "applied", &applied(31)).unwrap();
        assert_eq!(
            decode(&body_of(&sm)).unwrap().format,
            1,
            "serving never rebuilds: the stale bytes are still the stored ones"
        );
        let cut_at = 31;
        assert!(stored.meta.last_log_id.unwrap().index() < cut_at);
        // A member that applied the cut is at 31 or later, so it is past the stored snapshot.
        let applied_now = get_meta::<Applied>(&sm.db, "applied").unwrap().unwrap();
        assert!(applied_now.log_id.unwrap().index() >= cut_at);
    }

    #[test]
    fn a_snapshot_built_after_a_removal_carries_it_to_the_installer() {
        let _turn = INSTALL_TURN.lock().unwrap_or_else(|e| e.into_inner());
        // No Revoke anywhere: the leader only dropped member 3. Its built snapshot must carry the set
        // (format 2 uncut, format 3 when cut), and a member that installs it refuses 3 too.
        for cut in [0, 3] {
            let evs = history(5);
            let head = evs.len() as u64;
            let t = tempfile::tempdir().unwrap();
            let (ls, lsm) = fresh(&t.path().join("leader"));
            ls.commit_batch(evs).unwrap();
            put_meta(
                &lsm.db,
                "applied",
                &Applied {
                    log_id: None,
                    membership: Default::default(),
                    head,
                    revoked: BTreeSet::new(),
                    removed: BTreeSet::from([3]),
                },
            )
            .unwrap();
            if cut > 0 {
                ls.compact(cut).unwrap();
            }
            let body = lsm.build().unwrap().snapshot.get_ref().clone();
            let d = decode(&body).unwrap();
            assert_eq!(
                d.removed,
                BTreeSet::from([3]),
                "cut {cut}: the body carries the set"
            );
            assert_eq!(d.format, if cut > 0 { 3 } else { 2 }, "cut {cut}");
            let (_fs, fsm) = fresh(&t.path().join("follower"));
            fsm.install(Default::default(), Cursor::new(body))
                .unwrap_or_else(|e| panic!("cut {cut}: install failed: {e}"));
            assert!(
                fsm.access.is_removed(3),
                "cut {cut}: the installer refuses 3"
            );
        }
    }

    #[test]
    fn without_a_compactor_a_build_still_carries_the_cut() {
        let evs = history(25);
        let head = evs.len() as u64;
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("bare");
        std::fs::create_dir_all(&root).unwrap();
        let store = Arc::new(RedbStore::open(&root.join("talaan.redb")).unwrap());
        let sm = open_member(&root, &store, None, Arc::new(Access::new(1)));
        store.commit_batch(evs).unwrap();
        set_applied(&sm, head);
        store.compact(10).unwrap();
        // The store's boundary is the cut: the build must not write a format 1 body over it.
        let d = decode(&sm.build().unwrap().snapshot.get_ref().clone()).unwrap();
        assert_eq!((d.format, d.compacted_before), (3, 10));
    }

    #[test]
    fn a_record_without_bytes_is_built_again_at_open() {
        let evs = history(12);
        let head = evs.len() as u64;
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("leader");
        let (ls, lsm) = fresh(&root);
        ls.commit_batch(evs).unwrap();
        set_applied(&lsm, head);
        lsm.build().unwrap();
        // A record whose body is gone: the record without its bytes.
        let key = get_meta::<SnapshotRecord>(&lsm.db, "snapshot")
            .unwrap()
            .unwrap()
            .body
            .unwrap();
        let tx = lsm.bodies.begin_write().unwrap();
        tx.open_table(BODIES).unwrap().remove(key).unwrap();
        tx.commit().unwrap();
        assert!(lsm.read_snapshot().unwrap().is_none());
        drop(lsm);

        let reopened = open_member(
            &root,
            &ls,
            Some(Arc::new(Cut(ls.clone()))),
            Arc::new(Access::new(1)),
        );
        assert!(
            reopened.read_snapshot().unwrap().is_some(),
            "rebuilt at open"
        );
        assert_eq!(decode(&body_of(&reopened)).unwrap().head, head);
    }

    #[test]
    fn a_restart_finishes_a_format_three_install_with_its_steps() {
        let evs = history(30);
        let head = evs.len() as u64;
        let t = tempfile::tempdir().unwrap();
        let (ls, lsm) = fresh(&t.path().join("leader"));
        ls.commit_batch(evs).unwrap();
        set_applied(&lsm, head);
        ls.compact(12).unwrap();
        let leader_kept = kept(&ls);

        // The member stopped after its import and before the steps: the marker says what is left.
        let root = t.path().join("follower");
        let (fs, fsm) = fresh(&root);
        fs.import_batch(&leader_kept).unwrap();
        put_meta(
            &fsm.db,
            "installing",
            &Installing {
                meta: SnapshotMetaOf::<TypeConfig>::default(),
                from_head: 0,
                target_head: head,
                revoked: BTreeSet::new(),
                removed: BTreeSet::new(),
                compacted_before: 12,
            },
        )
        .unwrap();
        drop(fsm);

        let reopened = open_member(
            &root,
            &fs,
            Some(Arc::new(Cut(fs.clone()))),
            Arc::new(Access::new(1)),
        );
        assert!(
            meta_bytes(&reopened.db, "installing").unwrap().is_none(),
            "finished"
        );
        assert_eq!(fs.compacted_scanned().unwrap(), 12, "the steps ran");
        assert_eq!(kept(&fs), leader_kept);
        let a: Applied = get_meta(&reopened.db, "applied").unwrap().unwrap();
        assert_eq!(a.head, head);
        assert_eq!(decode(&body_of(&reopened)).unwrap().format, 3);
    }

    #[test]
    fn the_snapshot_format_is_the_lowest_the_state_needs() {
        for (revoked, compacted, want) in [
            (false, false, 1),
            (true, false, 2),
            (false, true, 3),
            (true, true, 3),
        ] {
            assert_eq!(
                snapshot_format(revoked, compacted),
                want,
                "revoked {revoked}, compacted {compacted}"
            );
        }
    }

    #[tokio::test]
    async fn a_format_three_build_waits_for_the_gate_too() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("gate");
        std::fs::create_dir_all(&root).unwrap();
        let store = Arc::new(RedbStore::open(&root.join("talaan.redb")).unwrap());
        let access = Arc::new(Access::new(1));
        access.set_release("0.8.0", "0.8.0");
        access.set_compacts();
        let sm = open_member(
            &root,
            &store,
            Some(Arc::new(Cut(store.clone()))),
            access.clone(),
        );
        store.commit_batch(history(8)).unwrap();
        store.compact(4).unwrap();
        let membership = StoredMembershipOf::<TypeConfig>::new(
            None,
            Membership::new(
                vec![BTreeSet::from([1])],
                BTreeMap::from([(1, Member::default()), (2, Member::default())]),
            )
            .unwrap(),
        );
        put_meta(
            &sm.db,
            "applied",
            &Applied {
                log_id: None,
                membership,
                head: store.head().unwrap(),
                revoked: BTreeSet::new(),
                removed: BTreeSet::new(),
            },
        )
        .unwrap();
        let mut sm = sm;
        assert!(
            sm.try_create_snapshot_builder(false).await.is_none(),
            "member 2 reports no release"
        );
        assert!(
            sm.try_create_snapshot_builder(true).await.is_some(),
            "a forced build runs"
        );
        access.observe_release(2, Some("0.8.0".into()));
        assert!(
            sm.try_create_snapshot_builder(false).await.is_none(),
            "a release alone does not pass a cut: member 2 may have no compactor"
        );
        access.observe_compacts(2, true);
        // A poll that reaches member 2 records its answer too (see `poll_releases`).
        access.observe_answer(2, Some("0.8.0".into()), true);
        assert!(
            sm.try_create_snapshot_builder(false).await.is_some(),
            "the gate passes"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_routine_build_goes_on_while_a_member_is_down_after_a_cut() {
        // Cut history, then member 2 goes down for longer than RELEASE_MAX_AGE. Routine builds
        // keep running on its last answer; a member whose last answer is old, or never came, still
        // defers them.
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("down");
        std::fs::create_dir_all(&root).unwrap();
        let store = Arc::new(RedbStore::open(&root.join("talaan.redb")).unwrap());
        let access = Arc::new(Access::new(1));
        access.set_release("0.8.0", "0.8.0");
        access.set_compacts();
        let sm = open_member(
            &root,
            &store,
            Some(Arc::new(Cut(store.clone()))),
            access.clone(),
        );
        store.commit_batch(history(8)).unwrap();
        store.compact(4).unwrap();
        let membership = StoredMembershipOf::<TypeConfig>::new(
            None,
            Membership::new(
                vec![BTreeSet::from([1])],
                BTreeMap::from([(1, Member::default()), (2, Member::default())]),
            )
            .unwrap(),
        );
        put_meta(
            &sm.db,
            "applied",
            &Applied {
                log_id: None,
                membership,
                head: store.head().unwrap(),
                revoked: BTreeSet::new(),
                removed: BTreeSet::new(),
            },
        )
        .unwrap();
        let mut sm = sm;
        assert!(
            sm.try_create_snapshot_builder(false).await.is_none(),
            "member 2 was never reached"
        );
        // Reached once, at the bar, then down.
        access.observe_release(2, Some("0.8.0".into()));
        access.observe_compacts(2, true);
        access.observe_answer(2, Some("0.8.0".into()), true);
        assert!(sm.try_create_snapshot_builder(false).await.is_some());
        tokio::time::advance(crate::access::RELEASE_MAX_AGE + std::time::Duration::from_secs(1))
            .await;
        assert!(
            sm.try_create_snapshot_builder(false).await.is_some(),
            "a routine build goes on with member 2 down past the freshness limit"
        );
        // Reached again at an old release (downgraded while down): the routine build defers.
        access.observe_release(2, Some("0.7.1".into()));
        access.observe_answer(2, Some("0.7.1".into()), true);
        assert!(
            sm.try_create_snapshot_builder(false).await.is_none(),
            "a member that answers with an old release blocks routine builds"
        );
        // A forced build is never gated.
        assert!(sm.try_create_snapshot_builder(true).await.is_some());
    }

    /// An Entry as Raft logs it, built from its JSON (the form `golden` tests use).
    fn entry(index: u64, payload: serde_json::Value) -> EntryOf<TypeConfig> {
        serde_json::from_value(serde_json::json!({
            "log_id": {"leader_id": 1, "index": index},
            "payload": {"Normal": payload},
        }))
        .unwrap()
    }

    /// An entry whose payload is the membership `voters` over `nodes`, as the log carries it.
    fn membership_entry(index: u64, voters: &[u64], nodes: &[u64]) -> EntryOf<TypeConfig> {
        let node = || crate::Member {
            raft_url: String::new(),
            ldap_url: String::new(),
            api_url: String::new(),

            spki: None,
        };
        let m = openraft::Membership::<u64, crate::Member>::new(
            vec![voters.iter().copied().collect::<BTreeSet<u64>>()],
            nodes
                .iter()
                .map(|id| (*id, node()))
                .collect::<std::collections::BTreeMap<u64, crate::Member>>(),
        )
        .unwrap();
        let mut e = entry(index, serde_json::json!([]));
        e.payload = EntryPayload::Membership(m);
        e
    }

    #[tokio::test]
    async fn a_follower_applies_a_removal_from_the_log_and_denies_the_id() {
        // The real apply path (not put_meta): a membership entry that drops 3 is applied.
        let t = tempfile::tempdir().unwrap();
        let store = Arc::new(RedbStore::open(&t.path().join("talaan.redb")).unwrap());
        let access = Arc::new(Access::new(1));
        let mut sm = open_member(t.path(), &store, None, access.clone());
        let stream = futures_util::stream::iter(vec![
            Ok::<_, io::Error>((membership_entry(1, &[1, 2, 3], &[1, 2, 3]), None)),
            Ok((membership_entry(2, &[1, 2], &[1, 2]), None)),
        ]);
        openraft::storage::RaftStateMachine::apply(&mut sm, stream)
            .await
            .unwrap();
        assert!(access.is_removed(3), "the applied removal denies the id");
        assert!(!access.is_removed(1) && !access.is_removed(2));
        let a: Applied = get_meta(&sm.db, "applied").unwrap().unwrap();
        assert_eq!(
            a.removed,
            BTreeSet::from([3]),
            "and is recorded with the applied state"
        );
    }

    #[tokio::test]
    async fn a_snapshot_install_unions_the_local_removed_set_with_what_it_drops() {
        // F3a with a non-empty local set: 3 is removed by a real apply, then a snapshot whose config
        // drops 2 and whose own removed set carries 5 is installed. Both sides are kept, 2 is added.
        let t = tempfile::tempdir().unwrap();
        let store = Arc::new(RedbStore::open(&t.path().join("talaan.redb")).unwrap());
        let access = Arc::new(Access::new(1));
        let mut sm = open_member(t.path(), &store, None, access.clone());
        let stream = futures_util::stream::iter(vec![
            Ok::<_, io::Error>((membership_entry(1, &[1, 2, 3], &[1, 2, 3]), None)),
            Ok((membership_entry(2, &[1, 2], &[1, 2]), None)),
        ]);
        openraft::storage::RaftStateMachine::apply(&mut sm, stream)
            .await
            .unwrap();
        assert!(
            access.is_removed(3),
            "3 is removed locally before the install"
        );
        let snap_nodes = std::collections::BTreeMap::from([(
            1u64,
            crate::Member {
                raft_url: String::new(),
                ldap_url: String::new(),
                api_url: String::new(),

                spki: None,
            },
        )]);
        let snap_m =
            openraft::Membership::<u64, crate::Member>::new(vec![BTreeSet::from([1])], snap_nodes)
                .unwrap();
        let log = entry(3, serde_json::json!([])).log_id;
        let meta = SnapshotMetaOf::<TypeConfig> {
            last_log_id: Some(log),
            last_membership: StoredMembershipOf::<TypeConfig>::new(Some(log), snap_m),
        };
        let body = encode(0, 2, 0, &BTreeSet::new(), &BTreeSet::from([5]), Vec::new()).unwrap();
        {
            let _turn = INSTALL_TURN.lock().unwrap_or_else(|e| e.into_inner());
            sm.install(meta, Cursor::new(body)).unwrap();
        }
        assert!(access.is_removed(3), "the local removed id is kept");
        assert!(access.is_removed(5), "the snapshot's removed id is taken");
        assert!(
            access.is_removed(2),
            "an id the snapshot's config drops is added"
        );
        assert!(
            !access.is_removed(1),
            "a member the snapshot still lists is not removed"
        );
    }

    #[tokio::test]
    async fn a_removal_alone_does_not_defer_a_policy_snapshot() {
        // No with_release here, so the release gate would fail for any member. A removal alone
        // is not a reason to wait for it (only a Revoke is).
        let t = tempfile::tempdir().unwrap();
        let store = Arc::new(RedbStore::open(&t.path().join("talaan.redb")).unwrap());
        let access = Arc::new(Access::new(1));
        let mut sm = open_member(t.path(), &store, None, access.clone());
        let stream = futures_util::stream::iter(vec![
            Ok::<_, io::Error>((membership_entry(1, &[1, 2, 3], &[1, 2, 3]), None)),
            Ok((membership_entry(2, &[1, 2], &[1, 2]), None)),
        ]);
        openraft::storage::RaftStateMachine::apply(&mut sm, stream)
            .await
            .unwrap();
        assert!(
            sm.try_create_snapshot_builder(false).await.is_some(),
            "a removal-only history builds a policy snapshot without a release"
        );
    }

    #[tokio::test]
    async fn a_forced_build_carries_a_non_empty_removed_set() {
        // A forced build (a follower needs a snapshot now) skips the gate and writes format 2 with `removed`.
        let t = tempfile::tempdir().unwrap();
        let store = Arc::new(RedbStore::open(&t.path().join("talaan.redb")).unwrap());
        let access = Arc::new(Access::new(1));
        let mut sm = open_member(t.path(), &store, None, access.clone());
        let stream = futures_util::stream::iter(vec![
            Ok::<_, io::Error>((membership_entry(1, &[1, 2, 3], &[1, 2, 3]), None)),
            Ok((membership_entry(2, &[1, 2], &[1, 2]), None)),
        ]);
        openraft::storage::RaftStateMachine::apply(&mut sm, stream)
            .await
            .unwrap();
        let mut builder = sm.try_create_snapshot_builder(true).await.unwrap();
        let snap = RaftSnapshotBuilder::build_snapshot(&mut builder)
            .await
            .unwrap();
        let data = decode(&snap.snapshot.get_ref().clone()).unwrap();
        assert_eq!(data.format, 2);
        assert_eq!(data.removed, BTreeSet::from([3]));
    }

    #[tokio::test]
    async fn a_compact_entry_on_a_member_without_a_compactor_halts_it() {
        // No compactor: the Compact is an apply error, never a skipped entry (the member would keep
        // history the cluster cut and diverge silently).
        let t = tempfile::tempdir().unwrap();
        let store = Arc::new(RedbStore::open(&t.path().join("talaan.redb")).unwrap());
        let mut sm = open_member(t.path(), &store, None, Arc::new(Access::new(1)));
        let e = entry(1, serde_json::json!({"compact": {"before": 1}}));
        let stream = futures_util::stream::iter(vec![Ok::<_, io::Error>((e, None))]);
        let err = openraft::storage::RaftStateMachine::apply(&mut sm, stream)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no compactor"), "{err}");
    }

    #[test]
    fn build_falls_back_to_the_pin_after_three_tries() {
        // Three moving tries make build() take the fallback: the counter says it did, and the
        // snapshot is still the one at the applied head.
        let t = tempfile::tempdir().unwrap();
        let (store, sm) = fresh(t.path());
        store.commit_batch(history(10)).unwrap();
        set_applied(&sm, 10);
        sm.moves.store(3, std::sync::atomic::Ordering::SeqCst);
        let snap = sm.build().unwrap();
        assert_eq!(
            sm.moves.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "three tries ran"
        );
        assert_eq!(
            sm.pinned_builds.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "then the pin"
        );
        assert_eq!(decode(&snap.snapshot.get_ref().clone()).unwrap().head, 10);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_compact_then_events_apply_waits_behind_a_pinned_build_for_a_bounded_time() {
        // apply is serial: an Events entry after a Compact waits until the pin clears. The hook holds
        // the pin for a known time, and the stall is measured.
        let t = tempfile::tempdir().unwrap();
        let (store, sm) = fresh(t.path());
        store.commit_batch(history(30)).unwrap();
        set_applied(&sm, 20);
        let pause = std::time::Duration::from_millis(400);
        let (pinned_tx, pinned_rx) = std::sync::mpsc::channel::<()>();
        *sm.hook.lock().unwrap() = Some(Box::new(move || {
            pinned_tx.send(()).unwrap();
            std::thread::sleep(pause);
        }));
        sm.moves.store(3, std::sync::atomic::Ordering::SeqCst);
        let build_sm = sm.clone();
        let build = tokio::task::spawn_blocking(move || build_sm.build().unwrap());
        tokio::task::spawn_blocking(move || pinned_rx.recv().unwrap())
            .await
            .unwrap();
        let mut apply_sm = sm.clone();
        let stream = futures_util::stream::iter(vec![
            Ok::<_, io::Error>((
                entry(21, serde_json::json!({"compact": {"before": 25}})),
                None,
            )),
            Ok((entry(22, serde_json::json!([])), None)),
        ]);
        let t0 = std::time::Instant::now();
        openraft::storage::RaftStateMachine::apply(&mut apply_sm, stream)
            .await
            .unwrap();
        let stall = t0.elapsed();
        build.await.unwrap();
        eprintln!(
            "STALL Compact then Events behind a pinned build: {stall:?} (pin held {pause:?})"
        );
        assert!(
            stall >= std::time::Duration::from_millis(100),
            "the Compact waited: {stall:?}"
        );
        assert!(
            stall < std::time::Duration::from_secs(5),
            "bounded by one build's pages: {stall:?}"
        );
    }

    #[test]
    fn a_build_never_pairs_a_cut_past_its_head() {
        // The applied head lags the scan point (a store commit ahead of its Applied write, the
        // case the lock prevents). The unlocked read retries and the last try fails loudly.
        let t = tempfile::tempdir().unwrap();
        let (store, sm) = fresh(t.path());
        store.commit_batch(history(10)).unwrap();
        store.compact(8).unwrap();
        set_applied(&sm, 2);
        assert!(
            sm.build_once().is_err(),
            "a scan point past head + 1 is an error, not a retry"
        );
        assert!(
            sm.build().is_err(),
            "a cut past the head is an error, never a snapshot"
        );
    }

    #[test]
    fn a_build_racing_applies_never_pairs_a_cut_past_its_head() {
        // Applies (the store commit, then the Compact with its Applied write) run beside builds.
        // Every snapshot a build returns must have its cut at most one past its head.
        let t = tempfile::tempdir().unwrap();
        let (store, sm) = fresh(t.path());
        let evs = history(120);
        std::thread::scope(|s| {
            let (store, sm) = (&store, &sm);
            s.spawn(move || {
                for (i, ev) in evs.into_iter().enumerate() {
                    store.commit_batch(vec![ev]).unwrap();
                    // The cut is the store head, one step behind, so a Compact always lands.
                    let cut = i as u64 + 1;
                    sm.commit_applied(Some(cut), Applied::default()).unwrap();
                }
            });
            s.spawn(move || {
                for _ in 0..200 {
                    let snap = sm.build().unwrap();
                    let d = decode(&snap.snapshot.get_ref().clone()).unwrap();
                    assert!(
                        d.compacted_before <= d.head + 1,
                        "cut {} past head {}",
                        d.compacted_before,
                        d.head
                    );
                }
            });
        });
    }

    #[test]
    fn a_compaction_waits_for_a_member_with_no_compactor() {
        use crate::access::Access;
        let a = Access::new(1);
        a.set_release("0.8.0", "0.8.0");
        // This member has no compactor, so the gate fails even though every release passes.
        assert!(!a.compaction_ok([1]));
        a.set_compacts();
        assert!(a.compaction_ok([1]));
        a.observe_release(2, Some("0.8.0".into()));
        assert!(
            !a.compaction_ok([1, 2]),
            "a polled member without a compactor blocks the cut"
        );
        a.observe_compacts(2, true);
        assert!(a.compaction_ok([1, 2]));
    }

    #[test]
    fn a_cut_member_refuses_the_071_body_it_cannot_represent() {
        let _turn = INSTALL_TURN.lock().unwrap_or_else(|e| e.into_inner());
        // The real 0.7.1 snapshot body (format 1, no cut). A member whose history was cut cannot
        // take it: installing would bring back the rows the cut removed.
        let t = tempfile::tempdir().unwrap();
        let (store, sm) = fresh(t.path());
        store.commit_batch(history(5)).unwrap();
        store.compact(3).unwrap();
        let bytes = include_bytes!("../testdata/v0.6.0/snapshot_data_v071.json").to_vec();
        let err = sm
            .install(Default::default(), Cursor::new(bytes))
            .unwrap_err();
        assert!(err.to_string().contains("refusing a format 1"), "{err}");
    }

    #[test]
    fn a_cut_member_refuses_a_format_two_snapshot_too() {
        let _turn = INSTALL_TURN.lock().unwrap_or_else(|e| e.into_inner());
        // Format 2 (a revoked set, no cut) is refused for the same reason as format 1: the member's
        // history below the cut is gone, so the snapshot cannot describe it.
        let evs = history(12);
        let head = evs.len() as u64;
        let t = tempfile::tempdir().unwrap();
        let (ls, _) = fresh(&t.path().join("leader"));
        ls.commit_batch(evs).unwrap();
        let events = kept(&ls);
        let (fs, fsm) = fresh(&t.path().join("compacted"));
        fs.import_batch(&events).unwrap();
        set_applied(&fsm, head);
        fs.compact(4).unwrap();
        let f2 = encode(head, 2, 0, &BTreeSet::from([7]), &BTreeSet::new(), events).unwrap();
        let err = fsm
            .install(Default::default(), Cursor::new(f2))
            .expect_err("a cut member refuses format 2")
            .to_string();
        assert!(err.contains("refusing a format 2 snapshot"), "{err}");
    }

    #[test]
    fn a_build_that_races_an_apply_retries_and_never_pairs_a_cut_past_its_head() {
        // A hook runs between the build's read and its pages: an apply then commits 10 events and
        // a Compact past the old head. The build must retry and return the new pairing.
        let t = tempfile::tempdir().unwrap();
        let (store, sm) = fresh(t.path());
        let mut evs = history(30);
        let tail = evs.split_off(20);
        store.commit_batch(evs).unwrap();
        set_applied(&sm, 20);
        let (s2, sm2) = (store.clone(), sm.clone());
        *sm.hook.lock().unwrap() = Some(Box::new(move || {
            s2.commit_batch(tail).unwrap();
            sm2.commit_applied(Some(25), Applied::default()).unwrap();
        }));
        let snap = sm.build().unwrap();
        let d = decode(&snap.snapshot.get_ref().clone()).unwrap();
        assert_eq!((d.head, d.compacted_before), (30, 25));
        assert!(d.compacted_before <= d.head + 1);
    }

    #[test]
    fn events_apply_while_a_fallback_build_is_pinned_and_a_compact_waits() {
        // The fallback pins the scan point and pages with the lock released. While the build is
        // parked in its pages an Events apply goes through, and a Compact apply waits for the pin.
        let t = tempfile::tempdir().unwrap();
        let (store, sm) = fresh(t.path());
        store.commit_batch(history(30)).unwrap();
        set_applied(&sm, 20);
        let (parked_tx, parked_rx) = std::sync::mpsc::channel::<()>();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        *sm.hook.lock().unwrap() = Some(Box::new(move || {
            parked_tx.send(()).unwrap();
            go_rx.recv().unwrap();
        }));
        let build_sm = sm.clone();
        let build = std::thread::spawn(move || build_sm.build_pinned().unwrap());
        parked_rx.recv().unwrap();
        let long = std::time::Duration::from_secs(10);

        let (ev_tx, ev_rx) = std::sync::mpsc::channel();
        let ev_sm = sm.clone();
        std::thread::spawn(move || {
            ev_sm.commit_applied(None, Applied::default()).unwrap();
            ev_tx.send(()).unwrap();
        });
        ev_rx
            .recv_timeout(long)
            .expect("an Events apply must not wait for a pinned build");

        let (c_tx, c_rx) = std::sync::mpsc::channel();
        let c_sm = sm.clone();
        std::thread::spawn(move || {
            c_sm.commit_applied(Some(25), Applied::default()).unwrap();
            c_tx.send(()).unwrap();
        });
        assert!(
            c_rx.recv_timeout(std::time::Duration::from_millis(300))
                .is_err(),
            "a Compact apply must wait for the pin"
        );
        go_tx.send(()).unwrap();
        let snap = build.join().unwrap();
        c_rx.recv_timeout(long)
            .expect("the Compact applies once the pin clears");
        let d = decode(&snap.snapshot.get_ref().clone()).unwrap();
        assert_eq!((d.head, d.compacted_before), (20, 0));
        assert_eq!(store.compacted_scanned().unwrap(), 25);
    }

    #[test]
    fn a_build_beside_a_far_behind_install_waits_and_stays_consistent() {
        let _turn = INSTALL_TURN.lock().unwrap_or_else(|e| e.into_inner());
        // Leader: 2500 events, cut at 2100 (three windows). Follower: empty, installs the snapshot
        // while a builder runs on the same state machine. Both must finish, with the install's lock
        // hold time printed for the record.
        let evs = history(2500);
        let head = evs.len() as u64;
        let t = tempfile::tempdir().unwrap();
        let (ls, lsm) = fresh(&t.path().join("leader"));
        ls.commit_batch(evs).unwrap();
        set_applied(&lsm, head);
        ls.compact(2100).unwrap();
        let snap = lsm.build().unwrap();
        let bytes = snap.snapshot.get_ref().clone();
        let leader_kept = kept(&ls);

        let (fs, fsm) = fresh(&t.path().join("follower"));
        let (install_took, builds) = std::thread::scope(|s| {
            let fsm = &fsm;
            let bytes = bytes.clone();
            let install = s.spawn(move || {
                let t0 = std::time::Instant::now();
                fsm.install(Default::default(), Cursor::new(bytes)).unwrap();
                t0.elapsed()
            });
            let builder = s.spawn(move || {
                let mut built = 0;
                for _ in 0..20 {
                    let snap = fsm.build().unwrap();
                    let d = decode(&snap.snapshot.get_ref().clone()).unwrap();
                    assert!(
                        d.compacted_before <= d.head + 1,
                        "cut {} head {}",
                        d.compacted_before,
                        d.head
                    );
                    built += 1;
                }
                built
            });
            (install.join().unwrap(), builder.join().unwrap())
        });
        eprintln!(
            "install ({head} events, 3 windows): {install_took:?}; {builds} builds beside it"
        );
        assert_eq!(
            kept(&fs),
            leader_kept,
            "the follower holds the leader's kept history"
        );
        assert_eq!(fs.compacted_scanned().unwrap(), 2100);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slow_body_write_does_not_stall_an_events_apply() {
        // The body write is parked inside its own transaction. An Events apply writes raft.redb, so
        // it goes through while the body write waits.
        let t = tempfile::tempdir().unwrap();
        let (store, sm) = fresh(t.path());
        store.commit_batch(history(30)).unwrap();
        set_applied(&sm, 20);
        let (parked_tx, parked_rx) = std::sync::mpsc::channel::<()>();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        *sm.body_hook.lock().unwrap() = Some(Box::new(move || {
            parked_tx.send(()).unwrap();
            go_rx.recv().unwrap();
        }));
        let build_sm = sm.clone();
        let build = tokio::task::spawn_blocking(move || build_sm.build().unwrap());
        tokio::task::spawn_blocking(move || parked_rx.recv().unwrap())
            .await
            .unwrap();
        let mut apply_sm = sm.clone();
        let stream = futures_util::stream::iter(vec![Ok::<_, io::Error>((
            entry(21, serde_json::json!([])),
            None,
        ))]);
        let applied = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            openraft::storage::RaftStateMachine::apply(&mut apply_sm, stream),
        )
        .await;
        // Release the write before asserting, so a failure does not leave the build parked.
        go_tx.send(()).unwrap();
        build.await.unwrap();
        applied
            .expect("an Events apply waited for the snapshot body write")
            .unwrap();
    }

    #[test]
    fn a_build_beside_a_parked_install_waits_and_then_sees_the_installed_state() {
        let _turn = INSTALL_TURN.lock().unwrap_or_else(|e| e.into_inner());
        // The import runs without the apply lock. A build started while it is parked waits for the
        // install, then builds the installed state, never the half-installed one.
        let evs = history(2500);
        let head = evs.len() as u64;
        let t = tempfile::tempdir().unwrap();
        let (ls, lsm) = fresh(&t.path().join("leader"));
        ls.commit_batch(evs).unwrap();
        set_applied(&lsm, head);
        ls.compact(2100).unwrap();
        let bytes = lsm.build().unwrap().snapshot.get_ref().clone();
        let leader_kept = kept(&ls);

        let (fs, fsm) = fresh(&t.path().join("follower"));
        let (parked_tx, parked_rx) = std::sync::mpsc::channel::<()>();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let (lock_tx, lock_rx) = std::sync::mpsc::channel::<bool>();
        let lock = fsm.lock.clone();
        *fsm.install_hook.lock().unwrap() = Some(Box::new(move || {
            lock_tx.send(lock.try_lock().is_ok()).unwrap();
            parked_tx.send(()).unwrap();
            go_rx.recv().unwrap();
        }));
        let install_sm = fsm.clone();
        let install =
            std::thread::spawn(move || install_sm.install(Default::default(), Cursor::new(bytes)));
        parked_rx.recv().unwrap();
        assert!(
            lock_rx.recv().unwrap(),
            "the import runs without the apply lock"
        );
        let build_sm = fsm.clone();
        let (built_tx, built_rx) = std::sync::mpsc::channel::<()>();
        let build = std::thread::spawn(move || {
            let snap = build_sm.build().unwrap();
            built_tx.send(()).unwrap();
            snap
        });
        assert!(
            built_rx
                .recv_timeout(std::time::Duration::from_millis(300))
                .is_err(),
            "a build waits for the install"
        );
        go_tx.send(()).unwrap();
        install.join().unwrap().unwrap();
        let snap = build.join().unwrap();
        let d = decode(&snap.snapshot.get_ref().clone()).unwrap();
        assert_eq!(
            (d.head, d.compacted_before),
            (head, 2100),
            "the build sees the installed state"
        );
        assert_eq!(kept(&fs), leader_kept);
    }

    #[test]
    fn a_stop_between_steps_or_before_the_record_is_finished_at_restart() {
        let _turn = INSTALL_TURN.lock().unwrap_or_else(|e| e.into_inner());
        // Each stop leaves the install's marker. The restart finishes it: the steps resume from the
        // scan point, and the record is written from the state.
        let evs = history(2500);
        let head = evs.len() as u64;
        let t = tempfile::tempdir().unwrap();
        let (ls, lsm) = fresh(&t.path().join("leader"));
        ls.commit_batch(evs).unwrap();
        set_applied(&lsm, head);
        ls.compact(2100).unwrap();
        let bytes = lsm.build().unwrap().snapshot.get_ref().clone();
        let leader_kept = kept(&ls);

        for before_record in [false, true] {
            let root = t.path().join(if before_record {
                "before-record"
            } else {
                "between-steps"
            });
            let (fs, fsm) = fresh(&root);
            if before_record {
                fsm.fail_before_finish
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            } else {
                fsm.fail_step
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            let r = fsm.install(Default::default(), Cursor::new(bytes.clone()));
            assert!(
                r.is_err(),
                "the injected stop (before record: {before_record})"
            );
            drop(fsm);
            let sm = open_member(
                &root,
                &fs,
                Some(Arc::new(Cut(fs.clone()))),
                Arc::new(Access::new(1)),
            );
            assert!(
                meta_bytes(&sm.db, "installing").unwrap().is_none(),
                "the install is finished at restart"
            );
            assert_eq!(kept(&fs), leader_kept);
            assert_eq!(fs.compacted_scanned().unwrap(), 2100);
            assert_eq!(decode(&body_of(&sm)).unwrap().head, head);
        }
    }

    #[test]
    fn a_build_whose_install_lands_between_its_pages_keeps_a_consistent_body() {
        let _turn = INSTALL_TURN.lock().unwrap_or_else(|e| e.into_inner());
        let t = tempfile::tempdir().unwrap();
        let applied = |index: u64, head: u64| Applied {
            log_id: Some(lid(index)),
            membership: Default::default(),
            head,
            revoked: BTreeSet::new(),
            removed: BTreeSet::new(),
        };
        // A leader with 2,500 events (three pages) and its snapshot.
        let (ls, lsm) = fresh(&t.path().join("leader"));
        ls.commit_batch(history(2500)).unwrap();
        put_meta(&lsm.db, "applied", &applied(2500, 2500)).unwrap();
        let leader = lsm.build().unwrap();
        let (meta, body) = (leader.meta.clone(), leader.snapshot.get_ref().clone());

        // A follower with the first 1,200 events: its build reads two pages.
        let (fs, fsm) = fresh(&t.path().join("follower"));
        fs.commit_batch(history(1200)).unwrap();
        put_meta(&fsm.db, "applied", &applied(1200, 1200)).unwrap();
        let inner = fsm.clone();
        *fsm.page_hook.lock().unwrap() = Some(Box::new(move || {
            inner.install(meta, Cursor::new(body)).unwrap();
        }));

        let built = fsm.build().unwrap();
        assert!(
            fsm.page_hook.lock().unwrap().is_none(),
            "the install ran between the pages"
        );
        // The build either read the state before the install, or retried after it: never a mix.
        let got = decode(built.snapshot.get_ref()).unwrap();
        assert!(got.head == 1200 || got.head == 2500, "head {}", got.head);
        assert_eq!(got.events.last().map(|e| e.seq), Some(got.head));
        // The install is newer, so it stays the stored snapshot.
        assert_eq!(decode(&body_of(&fsm)).unwrap().head, 2500);
    }

    #[test]
    fn a_body_key_is_not_reused_when_the_bodies_table_empties() {
        let t = tempfile::tempdir().unwrap();
        let (store, sm) = fresh(t.path());
        store.commit_batch(history(30)).unwrap();
        set_applied(&sm, 30);
        sm.build().unwrap();
        let first = get_meta::<SnapshotRecord>(&sm.db, "snapshot")
            .unwrap()
            .unwrap()
            .body
            .unwrap();
        let tx = sm.bodies.begin_write().unwrap();
        tx.open_table(BODIES).unwrap().remove(first).unwrap();
        tx.commit().unwrap();
        sm.build().unwrap();
        let second = get_meta::<SnapshotRecord>(&sm.db, "snapshot")
            .unwrap()
            .unwrap()
            .body
            .unwrap();
        assert!(second > first, "a body key is handed out once");
        assert_eq!(decode(&body_of(&sm)).unwrap().head, 30);
    }

    #[test]
    fn a_record_naming_another_head_is_not_served() {
        // A record whose head is not its body's head (a partial restore can pair files like this)
        // is not served: the bytes are not the snapshot the record describes.
        let t = tempfile::tempdir().unwrap();
        let (store, sm) = fresh(t.path());
        store.commit_batch(history(30)).unwrap();
        set_applied(&sm, 30);
        sm.build().unwrap();
        assert!(sm.read_snapshot().unwrap().is_some());
        let mut rec = get_meta::<SnapshotRecord>(&sm.db, "snapshot")
            .unwrap()
            .unwrap();
        rec.head += 1;
        put_meta(&sm.db, "snapshot", &rec).unwrap();
        assert!(sm.read_snapshot().unwrap().is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_poisoned_install_refuses_an_apply_until_restart() {
        let t = tempfile::tempdir().unwrap();
        let (ls, lsm) = fresh(&t.path().join("leader"));
        ls.commit_batch(history(30)).unwrap();
        set_applied(&lsm, 30);
        let snap = lsm.build().unwrap();
        let (meta, body) = (snap.meta.clone(), snap.snapshot.get_ref().clone());

        let (_fs, mut fsm) = fresh(&t.path().join("follower"));
        {
            // The install is sync; the turn (a std lock) is not held across the await below.
            let _turn = INSTALL_TURN.lock().unwrap_or_else(|e| e.into_inner());
            fsm.fail_before_finish
                .store(true, std::sync::atomic::Ordering::SeqCst);
            assert!(
                fsm.install(meta, Cursor::new(body)).is_err(),
                "the injected stop"
            );
        }

        let stream = futures_util::stream::iter(vec![Ok::<_, io::Error>((
            entry(31, serde_json::json!([])),
            None,
        ))]);
        let applied = openraft::storage::RaftStateMachine::apply(&mut fsm, stream).await;
        let err = applied.expect_err("an apply ran on a half-installed state");
        assert!(err.to_string().contains("restart"), "{err}");
    }
}
