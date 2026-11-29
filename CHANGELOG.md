# Changelog

## [Unreleased]

### Added
- Raft cluster adapter for the core `Consensus` port: redb Raft log, Directory-backed state
  machine with crash-safe apply and event-log snapshots, in-process network for tests.
- HTTP transport with a cluster secret, static cluster formation (`Cluster::form`), `GET /raft/status`.
- Add and remove members at runtime: `POST /raft/members`, `DELETE /raft/members/{id}`.
