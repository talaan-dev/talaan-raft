# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.7.3] - 2026-12-19

### Added
- `Observer` trait with `Cluster::with_observer`: the Raft state machine reports apply time, lock waits and holds,
  snapshot build time and body size, and the time of a failed snapshot build (`snapshot_build_failed`). Lock waits
  are reported after the lock is released, so an observer never extends a hold. Every method defaults to doing
  nothing, so a cluster without an observer is unchanged.

### Fixed
- After a compaction cut or a Revoke, routine snapshots no longer stop while a member is down. A down member counts by
  its last answer, so the log keeps being purged. Compact and Revoke proposals, `add_member`, and a member that answers
  with an older release still need a fresh answer, or refuse.

## [0.7.2] - 2026-12-14

### Changed
- Snapshot bodies are stored in `snapshots.redb`, next to `raft.redb`, in the data directory. A file-level copy
  (backup or restore) must include `raft.redb` and `snapshots.redb` together.
- The first start after the upgrade builds a snapshot at open, from the state the stored record describes. While a
  new body is staged, the disk holds about two snapshot bodies at once.
- A downgrade to 0.7.1 is only safe before any compaction cut.

### Fixed
- Writing a snapshot no longer holds up applies for as long as the snapshot takes to write. Applies now wait
  only for the short final step that records the snapshot.
- A snapshot install no longer holds the apply lock for the whole import. Snapshot builds wait for an install to
  finish, so none reads a half-installed directory.
- An install that fails after its events are stored refuses applies and builds until the member restarts, which
  finishes the install.
- `Cluster::compact` takes one snapshot when a compaction run reaches its cut, not one after every window. A call
  that reports `done` returns once the snapshot of the cut is in place; until then it reports `done: false` with the
  same `scanned`, and the same cut is called again. A snapshot the version gate declined is refused as windows are.

## [0.7.1] - 2026-12-12

### Changed
- `Cluster::compact`: leadership lost during its read barrier is now `MemberError::NotLeader` (with the leader when known),
  as `add_member` answers. The barrier is now bounded at 10 s; one that does not settle in time or loses quorum
  stays `Refused`.

## [0.7.0] - 2026-12-12

### Security
- serde_json 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650).

### Changed
- `add_member` and `rebind_member`: leadership lost while the change waits for its read barrier is now
  `NotLeader` (409, with a leader hint when one is known; during a leadership transfer the hint is the target,
  which may not lead yet), so the caller retries on the new leader. It was `Refused` (422). A barrier that times
  out is still `Refused`.
- Outbound Raft and forward clients with pinned member intermediates (`http::client_builder_pinned_for`,
  `HttpNetwork::with_identity_pinned`, `HttpForwarder::with_identity_pinned`) now check that the server
  certificate names the member the client dials (its URI SAN). A certificate for one member is refused at
  another member's address.
- Member records can carry the SPKI pin of the member certificate (`Member::spki`). In `Certificate` mode
  `add_member` requires it; in `Either` mode an add without a pin is allowed and stays unbound (`Either` is a
  migration mode; use `Certificate` for key-bound membership). A pin that is given is enforced for a certificate
  alone. In `Either`, a request that also carries the cluster secret is admitted whatever the key of its
  certificate. The Raft and forward routes refuse a certificate whose key does not match the record.
  To renew a key, run `rebind_member` first, then restart the member with the new certificate. From the rebind
  until that restart, the member's outgoing Raft messages (with the old certificate) are refused by its peers.
  `rebind_member` (`PUT /raft/members/{id}/spki`, with the cluster secret) sets a new pin for a renewed key. A
  removed or revoked id cannot be rebound. Records written before this release have no pin: they are admitted
  by id alone. Each such admission is counted by `Access::unbound_admissions()`, and the first one for each
  id logs a warning. Rebind every member after upgrading. Running an earlier release drops the binding, so
  rebind after any downgrade and upgrade again.
- Certificate modes (`Either` and `Certificate`): the sender id in a Raft message (the vote's candidate, the
  append's or snapshot's leader) must equal the certificate's member id. Secret mode is unchanged.
- Certificate modes: a node with no committed membership admits a certificate only for an id it was given.
  `form` gives it the founder ids, and `Cluster::admit_before_membership(ids)` gives them to a joiner. An unset
  list admits none (fail closed). Once a membership is committed, any certificate the listener
  verified and that is not revoked or removed is admitted, subject to the sender rule. Revoked members stay
  refused.
- A member that a committed membership change drops (a removal, with or without a revoke) is recorded as
  removed when that change applies on the member, and in every mode `add_member` refuses the id. The id is kept
  across restarts and snapshots, and a member that installs a snapshot also records the ids that snapshot
  drops. In the certificate mode (`Certificate`) the Raft routes refuse the removed id's certificate. In `Either`
  a removed id that presents the cluster secret is still admitted, and in `Secret` the routes check only the
  secret. Rotate the cluster secret when a member is removed.
- Removals applied by an earlier build are not on the removed list. Once every member runs this release and the version gate passes, run `revoke_member(id)` for each such id. Members running an earlier release do not apply the removed list, so upgrade every member before relying on it.
- Forward from a certificate is admitted only for an id in the leader's latest membership in its log, and never
  for a removed id.
- Outbound: `http::client_builder_pinned`, `HttpNetwork::with_identity_pinned` and
  `HttpForwarder::with_identity_pinned` require a pinned member intermediate (SPKI pin) to have signed the
  server leaf. With no pins they behave as the existing constructors, which are unchanged.

### Added
- **Cluster compaction in windows (for talaan 0.8.0).** `Cluster::compact(before)` runs on the leader and cuts the
  directory's history one window at a time: each window is one log entry, `{"compact":{"before":N}}`
  (`Entry::Compact`), and no window moves the scan point more than `COMPACT_WINDOW` (1000) sequence numbers. The
  leader picks the cut and writes it into the entry, so every member applies the same one. Each call returns
  `CompactStep { scanned, done }`; call again until `done`. It is refused while a membership change is not
  committed, and while the version gate does not pass. Every member that takes part needs a compactor:
  `Cluster::with_compactor(Arc<dyn Compactor>)`, backed by the store the `Directory` uses. A cut also waits
  until every member reports a compactor (`GET /raft/compaction`). A member without one halts when it applies
  a Compact entry rather than keeping history the cluster cut. The capability and release are polled, so a
  reading can be up to 30 s old (`RELEASE_MAX_AGE`); a member that loses its compactor in that window halts
  loudly at its next Compact. Once a cut exists, `add_member` refuses a joiner without a compactor.
- A compaction entry and its `Applied` record are written as one step under a lock, and a snapshot build reads
  them under the same lock (after a few unlocked tries), so a snapshot never pairs a cut past its head. If the
  scan point keeps moving, the build pins it instead of holding the lock for its pages: a Compact apply waits
  for that build, and an install waits too. Apply is serial, so Events entries queued behind that Compact wait
  as well; the stall is bounded by one build's pages.
- **Snapshot format 3** carries the cut (`compacted_before`), the revoked set and the kept events under
  `kept`. It has no `events` key, so a 0.7.1 member refuses it instead of installing it without its cut. A
  writer uses the lowest format the state needs: format 3 once history was compacted, else 2, else 1.
- A format 3 snapshot is built only through the version gate (as format 2 is), and a member installs it by
  importing its rows and then compacting to the cut in steps of at most `COMPACT_WINDOW`. A member whose
  history was compacted refuses a format 1 or 2 snapshot.
- Snapshot bytes are stored with their record. Serving returns the stored bytes and never rebuilds them. A
  record from an earlier version gets its bytes when the member opens.
- **Removing a member is committed to the log.** A new
  log entry, `Entry::Revoke`, names a member id. Once it commits, every member refuses that id's Raft traffic
  (inbound on both HTTP routers and outbound sends), and `add_member` refuses to reuse the id. The entry is
  `{"revoke":N}`; `Entry::Events` is the 0.7.1 batch, unchanged on the wire, so 0.7.1 members read every entry
  that is not a Revoke.
- Snapshot format 2 carries the revoked set. A snapshot without a `format` key is format 1, the 0.7.1 shape. A
  member refuses a snapshot format it does not know.
- `tls::server_config` (the Raft listener's TLS config: session resumption and TLS 1.3 tickets off) and
  `tls::peer_identity` (the member id and `notAfter` of a client certificate's URI SAN; the identity comes from the
  one member URI SAN, DNS names may sit next to it, and other SAN types are refused). The server binary
  attaches the identity to each connection; the routers refuse an expired one (401) or a revoked one (403)
  before any handler runs.
- `Cluster::with_release` and `Cluster::access`. Status reports `release`. `revoke_member` and `poll_releases`.
  Membership and snapshot gates: a Revoke waits for a committed membership with no pending change, and a
  format-2 snapshot is not built, while any member's release is unknown or older than the minimum given to
  `with_release`. Unknown counts as old. `add_member` refuses a joiner whose release is unknown or older; the
  HTTP add route checks the joiner's URL, then reads its release from `GET /raft/release`, which takes no
  credential and exposes only the release string. Revoked members are not asked. Until a member calls `with_release`, the gate fails
  closed, so `add_member` refuses every joiner.

- **Client identity for certificate mode.** `HttpNetwork::with_identity`, `HttpForwarder::with_identity`,
  `release_client_with_identity` and `http::client_builder_with_identity` take an optional `reqwest::Identity`
  (the member's certificate and key), so a member presents it to the peers that ask for one. `None` is the
  old behaviour.
- **`http::Auth` and `http::router_with_auth`, `forward::router_with_auth`.** `Auth::Secret` (the default:
  the bearer secret on every route, a certificate ignored), `Auth::Either` (`both`: a verified member
  certificate or the secret) and `Auth::Certificate` (`certs`: a verified member certificate only). The
  protocol routes, `/raft/forward` and `/raft/status` follow it. The membership routes (`/raft/members*`)
  take the secret only in every mode. `router_with_auth` takes the client that reads a joiner's release, so
  the joiner's CA and this member's certificate are used. A router in `Either` or `Certificate` also
  requires `https://` raft URLs for membership changes (`Access::https_only`): `add_member` and
  `set_addresses` refuse `http://` and `local://`. Other routers keep the old rule.
- **`/raft/release` reads at most 4 KiB.** A peer's answer over that size is treated as unknown.
- A client built with a member certificate does not follow redirects.
- `forward::router_with_auth` in `Either` or `Certificate` also requires `https://` raft URLs, the same rule as `router_with_auth`.
- **Status gains `mode`, `accepted_member_spki` and `cert_issuer_spki`**, optional and omitted when unset, so
  old readers and writers both work. The HTTP status route reports `mode` from the router's `Auth`.

### Changed
- **Breaking:** `http::router`, `http::router_with_body_limit`, `forward::router` and `forward::router_with_body_limit`
  take the member's `Arc<Access>` (from `Cluster::access`). `add_member` and `set_addresses` take `&Access` (for the
  https-only rule).
- **Breaking:** `Member` has a new public field `spki` (`None` for a record without a pin), so struct literals of
  `Member` must set it. The serialized record omits it when unset.
- **Breaking:** `Cluster::start` requires a network whose client implements `RaftNetworkV2`; the network is wrapped so
  that no send to a revoked member leaves the member.
- The lock resolves openraft 0.10.2, the version talaan ships (openraft's 0.10.1 is still accepted by the requirement).
- Hardening: validate snapshot vote and meta before install. `POST /raft/snapshot` refuses (422, logged) a snapshot
  whose last log id is beyond the leadership of its vote, or that is past the committed log id at the same index,
  before it reaches openraft's install assertions.
- `POST /raft/append` and `POST /raft/snapshot` share a per-member gate: an append over HTTP waits while a snapshot
  is checked and installed. A snapshot with a lower vote is passed to openraft, which answers with the higher vote;
  an uncommitted vote is refused (422).
- While a member installs a snapshot, appends to it wait (the gate covers the check and the install). A large install
  can make the leader's appends to that member time out; the leader retries them. A 2-member cluster can't commit
  during a snapshot install, so run 3 or more members.
- An empty cluster secret sends no `Authorization` header (`HttpNetwork`, `HttpForwarder`), for members that
  authenticate by certificate only. The routers still refuse a missing or empty bearer in `Secret` mode.

### Fixed
- `POST /raft/members` and `PUT /raft/members/{id}` refuse a `local://` raft URL with 400 in secret mode (the
  certificate modes already refuse it with 422 at the URL check). The in-process API still accepts `local://`
  unless https-only is on.

## [0.6.0] - 2026-12-05

### Changed
- **An append that carries entries may wait up to 400 ms for a follower's answer** (it waited 100 ms, openraft's
  heartbeat-derived timeout). Heartbeats keep 100 ms, so a dead member is noticed as fast as before, and 400 ms stays
  below the 500 ms election minimum (checked at compile time). A follower that's briefly busy, e.g. writing to disk
  under load, is no longer counted as failed and backed off. Measured in talaan-e2e's `raft-variants` workflow
  (talaan-e2e#16): fewer leader timeouts under load and with a delayed follower, no measurable change in throughput,
  and no leader churn with a slow or black-holed follower.

## [0.5.2] - 2026-12-05

### Changed
- README: a write sent to a follower is forwarded to the leader (the `talaan` server's default since 0.5.0); the
  referral is only what a follower without a forwarder answers.
- crates.io metadata: homepage and categories; the README's install line says the minor version, so it can't go
  stale.

### Fixed
- **A member that stopped while installing a snapshot could restart half-installed.** The install imported the
  snapshot's events one at a time and recorded it as applied only afterwards, so a crash in between left some of the
  events in and the old log position recorded. It now writes an "installing" marker first, imports the events in one
  batch (talaan-core 0.4.19 `replicate_batch`, all or nothing with talaan-store-redb 0.4.3), then records the install
  and drops the marker in one write. At restart, a member with all of the snapshot in finishes recording it; one with
  none of it forgets the install, and the leader sends it again; one with only part of it (a store that can't import
  atomically) refuses to start and says to run `talaan cluster remove <id>` on a healthy member and start it again
  with an empty data directory and a new id. All or nothing needs a store with an atomic `import_batch`
  (talaan-store-redb 0.4.3 or later); with an older store an interrupted install is refused at restart instead.
  A snapshot whose events don't continue the member's directory exactly to its head is refused before anything is
  written.
- `Cluster::start` refuses `with_snapshot_every(0)` (`cluster.snapshot_every = 0` in Talaan) instead of passing it
  to openraft, which would snapshot the whole event log at every commit. Nothing is created; give at least 1.

## [0.5.1] - 2026-12-01

### Security
- **A member that joined late, or fell behind by more than the kept log, could never catch up** (found by Patrick).
  A snapshot, the whole event log in one request, was refused by axum's default 2 MB body limit with `413`, forever.
  Even under that limit, openraft's default 200 ms snapshot timeout (150 ms for the request) failed any real snapshot
  over a real network. Now:
  - `/raft/snapshot` and `/raft/append` accept messages up to `http::DEFAULT_BODY_LIMIT` (64 MiB), set with
    `http::router_with_body_limit`. Votes and membership changes accept up to `http::SMALL_BODY_LIMIT` (1 MiB),
    forwarded writes up to `forward::FORWARD_BODY_LIMIT` (4 MiB), set with `forward::router_with_body_limit`;
  - sending a snapshot may take up to `SNAPSHOT_TIMEOUT_MS` (10 minutes).
  A member holds a snapshot about three times in memory while installing it: about 230 MiB at the 64 MiB limit, plus
  19 MiB per concurrent password check, so give members 512 MiB once the log nears 64 MiB. A larger snapshot is
  refused (413) instead of exhausting memory, and the leader logs an error naming the member, the size and
  `cluster.max_message_mib` (the Talaan server's setting from 0.5.1); that member stays behind until the limit and
  the memory are raised on every member. Streaming snapshots are planned for 0.7.0.
- **The cluster secret is checked before any body is read.** Every Raft and forward route checks the
  `Authorization` header in a layer that runs first, so a caller without the secret gets `401` without the member
  buffering its body (found by Carmen and Patrick while reviewing the fix above).
- **The cluster-secret check no longer reveals the secret's length through timing** (found by Patrick). The work
  depends only on what the caller sent.

### Changed
- README: `talaan-raft = "0.5.1"`.

## [0.5.0] - 2026-11-30

### Added
- `forward::HttpForwarder` (talaan-core's `Forwarder`) and `forward::router` (`POST /raft/forward`): a
  follower sends writes to the leader and returns its answer. Retries only when the leader certainly did not run
  the write; "may or may not" when it was sent without an answer (a 400 = not applied); "no leader reachable" within about 3 s. Needs talaan-core 0.4.3.
- `Cluster::runtime()`; `Cluster` is `Clone`.
- `http::client(ca_pem)`, `http::client_builder(ca_pem)` and `HttpNetwork::with_ca(secret, ca_pem)`: `https://`
  raft URLs verified against a given CA only (rustls; built-in and system roots dropped).
- `set_addresses()` and `PUT /raft/members/{id}`: new addresses for an existing member, so a
  running cluster can move Raft to its own port (serve both, move every member, close the old one;
  one election). README: "Raft on its own port".

### Changed
- talaan-core and talaan-store-redb come from crates.io by version (talaan-core 0.4.3), like the server, so a
  library patch release reaches every crate without a git-tag bump.

### Fixed
- Membership changes run one at a time on the leader: a `remove` could land between `set_addresses`' check and its
  change, and openraft's SetNodes would re-add the removed id as a learner. A voter that comes back as a learner
  is removed again and the move refused.
- A follower answers membership changes with the leader (409) before anything else, not "no member" (422).
- Member URLs are checked (`raft_url` http/https, `ldap_url` ldap/ldaps, `api_url` http/https).

## [0.4.1] - 2026-11-30

### Added
- `Cluster::is_new(data_dir)`: whether a member's Raft state never took part in a cluster (no vote, no log entry).
  Use it for lost-data checks instead of "raft.redb exists": a start that fails after opening the store leaves the
  file behind.

### Fixed
- A member's Raft state now records its member id, and starting it under another id is refused
  ("this Raft state belongs to member 1, not 7"), e.g. after an `ordinal_ids` mapping is removed or
  a volume is attached to the wrong pod: it could otherwise vote twice. State from 0.4.0 has no
  record and is taken as the member's own at the first start.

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
