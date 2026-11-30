//! The Raft log (its own redb file) and the state machine (Talaan's `Directory`).

use crate::TypeConfig;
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
use std::fmt::Debug;
use std::io::{self, Cursor};
use std::ops::RangeBounds;
use std::path::Path;
use std::sync::Arc;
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
}

/// A snapshot is the event log up to `head`; the log is append-only, so it can be re-read later.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotRecord {
    meta: SnapshotMetaOf<TypeConfig>,
    head: u64,
}

#[derive(Serialize, Deserialize)]
struct SnapshotData {
    head: u64,
    events: Vec<DirectoryEvent>,
}

#[derive(Clone)]
pub struct StateMachine {
    db: Arc<Database>,
    dir: Arc<Directory>,
}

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

pub(crate) fn open(
    path: &Path,
    dir: Arc<Directory>,
    id: u64,
) -> Result<(LogStore, StateMachine), String> {
    let db = Arc::new(Database::create(path).map_err(|e| e.to_string())?);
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
    let sm = StateMachine {
        db: db.clone(),
        dir,
    };
    sm.recover().map_err(|e| e.to_string())?;
    Ok((LogStore { db }, sm))
}

impl StateMachine {
    /// `Applied` is saved after the directory commit, so a crash in between leaves the
    /// directory exactly one entry ahead (commits are atomic). That entry is the next one.
    fn recover(&self) -> io::Result<()> {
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
        if !matches!(e.payload, EntryPayload::Normal(_)) || now < a.head {
            return Err(ioe("directory and Raft state disagree; refusing to start"));
        }
        a.log_id = Some(e.log_id());
        a.head = now;
        put_meta(&self.db, "applied", &a)
    }

    fn events_upto(&self, upto: u64) -> io::Result<Vec<DirectoryEvent>> {
        let mut out = Vec::new();
        let mut after = 0;
        while after < upto {
            let page = self.dir.store().events_after(after, 1000).map_err(ioe)?;
            let Some(last) = page.last() else { break };
            after = last.seq;
            out.extend(page.into_iter().filter(|e| e.seq <= upto));
        }
        Ok(out)
    }

    fn snapshot_of(
        &self,
        rec: &SnapshotRecord,
    ) -> io::Result<SnapshotOf<TypeConfig, Cursor<Vec<u8>>>> {
        // shortcut: the whole log in memory as JSON; stream it once directories exceed ~100k events.
        let data = SnapshotData {
            head: rec.head,
            events: self.events_upto(rec.head)?,
        };
        Ok(SnapshotOf::<TypeConfig, Cursor<Vec<u8>>> {
            meta: rec.meta.clone(),
            snapshot: Cursor::new(serde_json::to_vec(&data).map_err(ioe)?),
        })
    }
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
        let data: SnapshotData = serde_json::from_slice(snapshot.get_ref()).map_err(ioe)?;
        let have = head(&self.dir)?;
        if have > data.head {
            return Err(ioe("snapshot is older than this member's directory"));
        }
        for ev in data.events.iter().filter(|e| e.seq > have) {
            self.dir.replicate(ev).map_err(ioe)?;
        }
        let a = Applied {
            log_id: meta.last_log_id,
            membership: meta.last_membership.clone(),
            head: head(&self.dir)?,
        };
        put_meta(&self.db, "applied", &a)?;
        put_meta(&self.db, "snapshot", &SnapshotRecord { meta, head: a.head })
    }

    fn build(&self) -> io::Result<SnapshotOf<TypeConfig, Cursor<Vec<u8>>>> {
        let a: Applied = get_meta(&self.db, "applied")?.unwrap_or_default();
        let rec = SnapshotRecord {
            meta: SnapshotMetaOf::<TypeConfig> {
                last_log_id: a.log_id,
                last_membership: a.membership,
            },
            head: a.head,
        };
        let snap = self.snapshot_of(&rec)?;
        put_meta(&self.db, "snapshot", &rec)?;
        Ok(snap)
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
        let db = self.db.clone();
        let mut a: Applied = off(move || Ok(get_meta(&db, "applied")?.unwrap_or_default())).await?;
        while let Some((entry, responder)) = entries.try_next().await? {
            let log_id = entry.log_id();
            let out = match entry.payload {
                EntryPayload::Blank => vec![],
                EntryPayload::Normal(batch) => {
                    let dir = self.dir.clone();
                    blocking(move || dir.apply_committed(batch.0)).await?
                }
                EntryPayload::Membership(m) => {
                    a.membership = StoredMembershipOf::<TypeConfig>::new(Some(log_id), m);
                    vec![]
                }
            };
            a.log_id = Some(log_id);
            let (db, dir, mut rec) = (self.db.clone(), self.dir.clone(), a.clone());
            a = off(move || {
                rec.head = head(&dir)?;
                put_meta(&db, "applied", &rec)?;
                Ok(rec)
            })
            .await?;
            if let Some(r) = responder {
                r.send(out);
            }
        }
        Ok(())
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

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<SnapshotOf<TypeConfig, Self::SnapshotData>>, io::Error> {
        let me = self.clone();
        off(
            move || match get_meta::<SnapshotRecord>(&me.db, "snapshot")? {
                Some(rec) => Ok(Some(me.snapshot_of(&rec)?)),
                None => Ok(None),
            },
        )
        .await
    }
}
