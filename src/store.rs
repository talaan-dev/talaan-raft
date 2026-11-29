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

// shortcut: redb calls block the async task briefly (one fsync per call); move them to
// spawn_blocking if Raft heartbeats ever stall under write load.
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
        let tx = self.db.begin_read().map_err(ioe)?;
        let t = match tx.open_table(LOG) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(vec![]),
            Err(e) => return Err(ioe(e)),
        };
        let r = (range.start_bound().cloned(), range.end_bound().cloned());
        t.range(r)
            .map_err(ioe)?
            .map(|r| {
                let (_, v) = r.map_err(ioe)?;
                serde_json::from_slice(v.value()).map_err(ioe)
            })
            .collect()
    }

    async fn read_vote(&mut self) -> Result<Option<VoteOf<TypeConfig>>, io::Error> {
        get_meta(&self.db, "vote")
    }
}

impl RaftLogStorage<TypeConfig> for LogStore {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<TypeConfig>, io::Error> {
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

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &VoteOf<TypeConfig>) -> Result<(), io::Error> {
        put_meta(&self.db, "vote", vote)
    }

    async fn save_committed(&mut self, c: Option<LogIdOf<TypeConfig>>) -> Result<(), io::Error> {
        put_meta(&self.db, "committed", &c)
    }

    async fn read_committed(&mut self) -> Result<Option<LogIdOf<TypeConfig>>, io::Error> {
        Ok(get_meta::<Option<LogIdOf<TypeConfig>>>(&self.db, "committed")?.flatten())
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
        let tx = self.db.begin_write().map_err(ioe)?;
        {
            let mut t = tx.open_table(LOG).map_err(ioe)?;
            for e in entries {
                t.insert(e.index(), serde_json::to_vec(&e).map_err(ioe)?.as_slice())
                    .map_err(ioe)?;
            }
        }
        tx.commit().map_err(ioe)?;
        callback.io_completed(Ok(()));
        Ok(())
    }

    async fn truncate_after(&mut self, last: Option<LogIdOf<TypeConfig>>) -> Result<(), io::Error> {
        let from = last.map_or(0, |l| l.index() + 1);
        let tx = self.db.begin_write().map_err(ioe)?;
        tx.open_table(LOG)
            .map_err(ioe)?
            .retain(|k, _| k < from)
            .map_err(ioe)?;
        tx.commit().map_err(ioe)
    }

    async fn purge(&mut self, log_id: LogIdOf<TypeConfig>) -> Result<(), io::Error> {
        put_meta(&self.db, "purged", &log_id)?;
        let upto = log_id.index();
        let tx = self.db.begin_write().map_err(ioe)?;
        tx.open_table(LOG)
            .map_err(ioe)?
            .retain(|k, _| k > upto)
            .map_err(ioe)?;
        tx.commit().map_err(ioe)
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

pub(crate) fn open(path: &Path, dir: Arc<Directory>) -> Result<(LogStore, StateMachine), String> {
    let db = Arc::new(Database::create(path).map_err(|e| e.to_string())?);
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
                "the directory has data but this member has no Raft state: start cluster members from an empty directory",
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
        let a: Applied = get_meta(&self.db, "applied")?.unwrap_or_default();
        Ok((a.log_id, a.membership))
    }

    async fn apply<S>(&mut self, mut entries: S) -> Result<(), io::Error>
    where
        S: Stream<Item = Result<EntryResponder<TypeConfig>, io::Error>> + Unpin + OptionalSend,
    {
        let mut a: Applied = get_meta(&self.db, "applied")?.unwrap_or_default();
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
            a.head = head(&self.dir)?;
            put_meta(&self.db, "applied", &a)?;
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
        let data: SnapshotData = serde_json::from_slice(snapshot.get_ref()).map_err(ioe)?;
        let have = head(&self.dir)?;
        if have > data.head {
            return Err(ioe("snapshot is older than this member's directory"));
        }
        let dir = self.dir.clone();
        blocking(move || {
            for ev in data.events.iter().filter(|e| e.seq > have) {
                dir.replicate(ev)?;
            }
            Ok(())
        })
        .await?;
        let a = Applied {
            log_id: meta.last_log_id,
            membership: meta.last_membership.clone(),
            head: head(&self.dir)?,
        };
        put_meta(&self.db, "applied", &a)?;
        put_meta(
            &self.db,
            "snapshot",
            &SnapshotRecord {
                meta: meta.clone(),
                head: a.head,
            },
        )
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<SnapshotOf<TypeConfig, Self::SnapshotData>>, io::Error> {
        match get_meta::<SnapshotRecord>(&self.db, "snapshot")? {
            Some(rec) => Ok(Some(self.snapshot_of(&rec)?)),
            None => Ok(None),
        }
    }
}
