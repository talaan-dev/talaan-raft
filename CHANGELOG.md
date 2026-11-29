# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [0.4.0] - 2026-11-30

### Added
- `seed()`: start a cluster from an existing server's data. The seeding member forms a cluster of
  one and replays the old event log through Raft, so change numbers, times and actors stay the
  same (history and time travel carry over); members added afterwards copy it. Resumable,
  refuses clusters with other voters or other data, and compacted (gapped) sources.

### Fixed
- A cycle between the cluster and its directory kept the store open after shutdown.

## [0.3.0] - 2026-11-30

### Added
- Raft cluster adapter for the core `Consensus` port: redb Raft log, Directory-backed state
  machine with crash-safe apply and event-log snapshots, in-process network for tests.
- HTTP transport with a cluster secret, static cluster formation (`Cluster::form`), `GET /raft/status`.
- Add and remove members at runtime: `POST /raft/members`, `DELETE /raft/members/{id}`.
- Pre-vote and standard (one leader per term) Raft ids, so a restarting member can't depose a
  healthy leader. `form()` refuses a member list without this member.

### Known limits
- Snapshots are held in memory as JSON (fine up to ~100k changes).
