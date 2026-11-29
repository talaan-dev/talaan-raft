# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [0.3.0] - 2026-11-30

### Added
- Raft cluster adapter for the core `Consensus` port: redb Raft log, Directory-backed state
  machine with crash-safe apply and event-log snapshots, in-process network for tests.
- HTTP transport with a cluster secret, static cluster formation (`Cluster::form`), `GET /raft/status`.
- Add and remove members at runtime: `POST /raft/members`, `DELETE /raft/members/{id}`.
- Pre-vote and standard (one leader per term) Raft ids, so a restarting member can't depose a
  healthy leader. `form()` refuses a member list without this member.

### Known limits
- A cluster starts from empty data (a `--seed` path for an existing server is planned).
- Snapshots are held in memory as JSON (fine up to ~100k changes).
