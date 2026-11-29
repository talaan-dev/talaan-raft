# talaan-raft: automatic failover with Raft (proposal)

Status: proposal, 2026-11-30. Owner: Carl. Core changes: Franco.

## Goal

Three or five Talaan servers act as one. Any member can serve reads. Writes go to the elected
leader. If the leader dies, the others elect a new one within a few seconds and no committed
write is lost.

## Shape (ports and adapters)

```
            talaan-core (Franco)                         talaan-raft (Carl)
  LDAP/SCIM/API ──► Directory: validate under write lock
                       │
                       ▼  commit_all(batch)
                 ┌───────────────┐   propose(batch)  ┌──────────────────────────┐
                 │ port Consensus │ ───────────────► │ openraft node            │
                 └───────────────┘                   │  raft log (own redb file) │
                       ▲                             │  network: HTTP /raft/*    │
                       │ apply_committed(batch)      │  state machine ──────────┼─┐
                 Directory (every member) ◄──────────┴──────────────────────────┘ │
                       │ store.commit_batch + sinks + signal          ◄──────────┘
```

- **The Raft log is not the event log.** Raft must be able to throw away uncommitted entries
  when leadership changes, but Talaan's event log is history and never shrinks backwards. So the
  Raft log lives in talaan-raft's own small redb file and is truncated after snapshots, and the
  event log is the **state machine**. Each Raft entry carries one batch of `PendingEvent`s
  (one LDAP operation, including its referential-integrity side effects).
- **The event log only ever holds committed writes.** A member therefore never has to roll its
  directory back: it can only lag behind.
- **The result is deterministic on every member.** `PendingEvent` already carries the leader's
  `at_ms`, the actor and the full entry state, and `commit_batch` numbers events from `head()`.
  Applying the same batches in the same order gives identical logs and identical `seq` on every
  member. A Raft index is not the same thing as a `seq`.
- **Writes are validated once, on the leader**, under the existing write lock. The lock stays
  held until the batch is applied locally, so the next write validates against fresh state.
  shortcut: this serialises writes at one Raft round trip each (about 1–5 ms on a LAN). That
  is fine for a directory; upgrade to pipelined validation only if write throughput matters.

## What core needs (exact signatures for Franco)

```rust
// application/ports.rs
/// For agreeing on writes with other servers before they are applied (a Raft cluster).
pub trait Consensus: Send + Sync {
    /// Ok when this server may take writes now. Otherwise Err(DirError::Referral(leader_ldap_url)),
    /// or Err(DirError::Unavailable(..)) while there is no leader. Cheap; called before validation.
    fn writable(&self) -> Result<(), DirError>;
    /// Agree on `batch` and apply it on every member in order. Blocks until it has been applied
    /// on this server, then returns the events as applied here. Called with the directory's write
    /// lock held, from a blocking thread. Never called with an empty batch.
    fn propose(&self, batch: Vec<PendingEvent>) -> Result<Vec<DirectoryEvent>, DirError>;
}

// application/directory.rs
impl Directory {
    pub fn with_consensus(self, c: Arc<dyn Consensus>) -> Self;
    /// Apply a batch the cluster agreed on: store.commit_batch, then note_unlock, sinks and
    /// signal, exactly like commit_all. No validation and no write lock (the leader is holding
    /// it while it waits for this). Only the consensus adapter calls this.
    pub fn apply_committed(&self, batch: Vec<PendingEvent>) -> Result<Vec<DirectoryEvent>, DirError>;
}

// DirError: a new variant → LDAP 52 unavailable, HTTP 503
Unavailable(String),
```

Behaviour changes in core when a consensus adapter is set:
1. `ensure_writable()` calls `consensus.writable()` after the existing `read_only` check.
2. `commit_all(evs)` calls `consensus.propose(evs)` instead of doing the store, sinks and
   signal steps itself (apply_committed does those).
3. With no consensus adapter set, nothing changes. A single server keeps working exactly as it
   does today.

`PendingEvent` must be `Serialize + Deserialize` (it is carried in Raft entries). `DirectoryEvent`
already is.

That is the whole core surface: one port, two methods, one error variant.

## What talaan-raft does (mine)

- `openraft` 0.9. The node type is `{ raft_url, ldap_url, api_url }`, so referrals can name the
  leader's LDAP URL.
- **Raft log store:** its own redb file (`raft.redb`) holding the vote, log entries and the
  last-purged id.
- **Idempotent apply across crashes, with no store change:** before applying entry *i*, record
  `(i, store.head())` in raft.redb. On restart, if the store's head is past the recorded head,
  entry *i* was applied (because `commit_batch` is atomic), so skip it.
- **Snapshots:** a snapshot is "the event log up to `seq`". A lagging member installs it by
  importing `events_after(its head)` through `Directory::replicate`. Because members never
  diverge, they only need to catch up.
- **Network:** HTTP routes `/raft/append`, `/raft/vote`, `/raft/snapshot` merged into the 8080
  listener, authenticated with a cluster secret (Bearer), and TLS when the listener has it.
- **Read replicas become Raft learners:** they receive the same log and never vote.
  talaan-replica (HTTP pull) stays for replicas outside the cluster.
- **Lockout:** Franco's `PrimaryReporter` gets the leader's api_url from the Raft node's
  metrics on each report.
- **Admin:** `talaan cluster init|join|leave|status` (CLI in the binary, which calls talaan-raft).

Public API for the binary:
```rust
pub struct RaftConfig { pub id: u64, pub raft_url: String, pub ldap_url: String,
                        pub api_url: String, pub data_dir: PathBuf, pub secret: String }
pub async fn start(cfg: RaftConfig, dir: Arc<Directory>) -> Result<Cluster, String>;
impl Cluster {
    pub fn consensus(&self) -> Arc<dyn Consensus>;  // give to Directory::with_consensus
    pub fn router(&self) -> axum::Router;          // merge into the HTTP listener
    pub fn leader_api_url(&self) -> Option<String>;
}
```
There is an ordering knot to untie in the binary: `Directory` needs the consensus adapter, and the
state machine needs `Directory`. Solve it with a `OnceLock<Arc<Directory>>` that `start` fills,
so `consensus()` can exist first.

## Things the binary (Franco) must handle

- `bootstrap()` writes the suffix and OUs. On a non-leader it now gets `Referral`, which it should
  ignore. On a fresh cluster only the first leader bootstraps.
- Existing data: `seed()` replays an old server's log through Raft on a cluster of one; others
  are added afterwards. Compaction (gaps in seq) is refused in cluster mode for now. Members that fall behind a compacted log
  need a full-state snapshot install (`EntryStore` replace). That comes later.

## Not in v1

- Linearizable reads. Follower reads can be a few milliseconds stale. Time-travel reads by
  `seq` are exact.
- Membership changes beyond one member at a time (the API adds or removes one; openraft
  handles the joint consensus).
- Multi-region tuning.

## Tests

- In process: three `Directory`s plus three Raft nodes wired by an in-memory network adapter.
  Write on the leader, read on the followers, kill the leader, check a new one is elected and
  the logs are byte-identical, and that writes to a follower return `Referral`.
- e2e (talaan-e2e/tests/raft.rs): three real servers, `kill -9` the leader during writes, and
  check no acknowledged write is lost.
