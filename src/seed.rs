//! Start a cluster from an existing server's data, keeping its whole history.
//!
//! The seeding member forms a cluster of one (so it leads at once), then replays the old
//! event log through Raft as ordinary committed batches. Members added afterwards with
//! `add_member` copy it like any other data. Because the directory numbers events from its
//! head, the replayed log has the same change numbers and times as the original, so history
//! and time travel carry over exactly. It is safe to run again: it continues from wherever the
//! cluster's log stops, provided that log is a prefix of the source.

use crate::{Batch, Cluster, Entry, Member, status};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use talaan_core::{EntryStore, PendingEvent};

const CHUNK: usize = 256;

/// Replay `source` into the cluster through this member. Returns how many events were
/// replayed now (0 when it was already done). Run it before the server takes client writes:
/// a client write in between would take a change number the source needs, and seeding stops.
pub async fn seed(cluster: &Cluster, me: Member, source: &dyn EntryStore) -> Result<u64, String> {
    let raft = cluster.raft().ok_or("cluster not started")?;
    let id = cluster.id();
    let only_me = || {
        let st = status(raft);
        if st.voters == vec![id] {
            Ok(())
        } else {
            Err(format!(
                "seeding needs a cluster of just this member, but the voters are {:?}; seed first, then add members",
                st.voters
            ))
        }
    };
    if raft.is_initialized().await.map_err(|e| e.to_string())? {
        only_me()?; // an existing cluster: refuse before waiting for anything
    } else {
        cluster.form(BTreeMap::from([(id, me)])).await?;
    }
    // Wait until this member leads and has applied its own term's entry.
    let start = Instant::now();
    while cluster.writable().is_err() {
        if start.elapsed() > Duration::from_secs(30) {
            return Err("this member did not become a writable leader within 30 s".into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    only_me()?;

    let dir = cluster.directory().ok_or("cluster not started")?;
    let mut have = dir.store().head().map_err(|e| e.to_string())?;
    let want = source.head().map_err(|e| e.to_string())?;
    if have > want {
        return Err(format!(
            "the cluster already has {have} changes, more than the source's {want}"
        ));
    }
    if have > 0 {
        // Resuming: what's here must be the start of the source, not other data.
        let ours = dir
            .store()
            .events_after(have - 1, 1)
            .map_err(|e| e.to_string())?;
        let theirs = source
            .events_after(have - 1, 1)
            .map_err(|e| e.to_string())?;
        let same = |a: &talaan_core::DirectoryEvent, b: &talaan_core::DirectoryEvent| {
            (a.seq, a.at_ms, &a.dn, a.kind.as_str(), &a.entry)
                == (b.seq, b.at_ms, &b.dn, b.kind.as_str(), &b.entry)
        };
        if !(ours.len() == 1 && theirs.len() == 1 && same(&ours[0], &theirs[0])) {
            return Err(format!(
                "the cluster's first {have} changes are not the source's; seed only a new cluster"
            ));
        }
    }
    let mut replayed = 0u64;
    while have < want {
        let page = source
            .events_after(have, CHUNK)
            .map_err(|e| e.to_string())?;
        if page.is_empty() {
            break;
        }
        for (i, ev) in page.iter().enumerate() {
            if ev.seq != have + 1 + i as u64 {
                return Err(format!(
                    "the source skips from change {} to {} (a compacted log); seed from a full backup",
                    have + i as u64,
                    ev.seq
                ));
            }
        }
        let batch: Vec<PendingEvent> = page
            .iter()
            .map(|e| PendingEvent {
                at_ms: e.at_ms,
                actor: e.actor.clone(),
                dn: e.dn.clone(),
                kind: e.kind,
                entry: e.entry.clone(),
                from: e.from.clone(),
            })
            .collect();
        let applied = raft
            .client_write(Entry::Events(Batch(batch)))
            .await
            .map_err(|e| format!("replaying changes {}..: {e}", have + 1))?
            .data;
        let first = applied.first().map(|e| e.seq);
        if first != Some(have + 1) || applied.len() != page.len() {
            return Err(format!(
                "change {} landed as {first:?}: something else wrote to the cluster while seeding",
                have + 1
            ));
        }
        have += page.len() as u64;
        replayed += page.len() as u64;
    }
    Ok(replayed)
}
