# talaan-raft

Automatic failover for Talaan: three or five directory servers form one Raft cluster.

**Docs:** [A cluster with automatic failover](https://talaan-dev.github.io/docs/guides/replication.html#a-cluster-with-automatic-failover-raft).
Built into the `talaan` server (`[cluster]`, or the chart's `cluster.enabled`); this crate is for embedding.

Part of [Talaan](https://github.com/talaan-dev/talaan), a lightweight LDAPv3 + SCIM directory server with a full
change history. The leader validates each write; a majority agrees on it through
[openraft](https://github.com/databendlabs/openraft); every member applies it. If the leader dies, the others elect a
new one in about a second, and no acknowledged write is lost. A write sent to a follower is forwarded to the leader
([write forwarding](#write-forwarding); the `talaan` server does this by default since 0.5.0), so a client can write
to any member; without a forwarder, the follower answers with an LDAP referral to the leader. See
[DESIGN.md](DESIGN.md).

## HTTP API (Bearer cluster secret)

| Route | Does |
|---|---|
| `POST /raft/append`, `/raft/vote`, `/raft/snapshot` | Raft between members |
| `GET /raft/status` | id, state, leader, term, voters, members |
| `POST /raft/members` `{"id", "member": {raft_url, ldap_url, api_url}, "voter": true}` | add a member (it copies the directory first, then votes; `voter: false` makes a read replica) |
| `DELETE /raft/members/{id}` | remove a member (the last voter can't be removed) |
| `PUT /raft/members/{id}` `{raft_url, ldap_url, api_url}` | new addresses for the SAME member (e.g. Raft moving to its own port); never point an id at another machine |

Membership changes run on the leader; any other member answers 409 with the leader to retry at.
Never re-add a removed id with empty data: give it a new id.

## Raft on its own port

`http::router` is a plain axum `Router`: serve it on the HTTP port next to the API (0.4) or on a
listener of its own (0.5: plain HTTP on an internal port, reachable only from the other members,
so the public HTTP port can serve HTTPS). Each member's `raft_url` says where its Raft is.

Moving a running cluster: serve Raft on both ports, rewrite every member's `raft_url` through the
leader (`PUT /raft/members/{id}`), then stop serving `/raft/*` on the old port. The leader keeps its
old connections until they fail, so expect one election and a write pause of about a second
(`tests/raft_port.rs`).

## TLS between members

Members' `raft_url`s may be `https://`. `talaan_raft::http::client(Some(ca_pem))` (or
`HttpNetwork::with_ca`) trusts only the certificates in that PEM, so a private CA, not the system
roots, vouches for a member; `client_builder` is the same without timeouts. The server terminates
TLS on its Raft listener.

Membership changes (`add_member`, `remove_member`, `set_addresses`) run one at a time on the
leader, and a follower answers them with the leader (HTTP 409).

Removing a member with `revoke_member` commits a Revoke to the log. Once it commits, every member
refuses that id: inbound on the Raft routers when the listener is TLS (`tls::server_config` turns
session resumption off, and `tls::peer_identity` reads the id from the client certificate) and outbound
sends from every member. `add_member` refuses that id from then on. A Revoke waits until the
committed membership has no pending change and every member reports a `release` (set with
`Cluster::with_release`, polled with `poll_releases`) at least the minimum; unknown counts as old.

A member that a committed membership change drops (`remove_member`, without a Revoke) is recorded as removed
once that change applies on the member. In every mode `add_member` refuses its id, and the id is kept across
restarts and snapshots. What the Raft routes do with it depends on the mode:

- `Certificate`: the routers refuse the removed id's certificate.
- `Either`: the routers still admit a removed id that presents the cluster secret. Rotate the cluster secret
  when a member is removed.
- `Secret`: the routers check only the cluster secret. Rotate the cluster secret when a member is removed.

Each member record can carry the SPKI pin of its certificate (`Member::spki`). In `Certificate` mode
`add_member` requires it; in `Either` mode an add without a pin is allowed and stays unbound. `Either` is a
migration mode; use `Certificate` for key-bound membership. A pin that is given is enforced for a certificate
alone. In `Either`, a request that also carries the cluster secret is admitted whatever the key of its
certificate. To renew a key, run `rebind_member` first, then restart the member with the new certificate. From
the rebind until that restart, the member's outgoing Raft messages (with the old certificate) are refused by its
peers. The Raft and
forward routes refuse a certificate whose key differs from the record. A key renewal is a `rebind_member`
(`PUT /raft/members/{id}/spki`, with the cluster secret). Records without a pin are admitted by id alone:
each such admission is counted by `Access::unbound_admissions()`, and the first one for each id logs a
warning. Rebind every member after an upgrade.
An earlier release ignores the pin, so running one drops the binding; rebind again after any downgrade and
upgrade.

Removals applied by an earlier build are not on the removed list. Once every member runs this release and the version gate passes, run `revoke_member(id)` for each such id. Members running an earlier release do not apply the removed list, so upgrade every member before relying on it.

## Auth modes

`http::router_with_auth` takes an `Auth` mode that decides how the Raft routes admit a request (`cluster.auth` in the
`talaan` server):

- `Auth::Secret` (the default, `"secret"`): the cluster secret as a Bearer token. A client certificate is ignored.
- `Auth::Certificate` (`"certs"`): a verified member certificate only. The secret is not read on these routes.
- `Auth::Either` (`"both"`): a verified member certificate, or the cluster secret; either one is enough.

Membership routes (`/raft/members*`) take the cluster secret in every mode. In `Either` and `Certificate`, member
`raft_url`s must be `https://` (`Access::https_only`): `add_member` and `set_addresses` refuse `http://` and
`local://`. The router sets this when it is built, so an in-process `add_member` made before that is not covered.

`Either` is a migration mode. Its secret fallback admits a removed id that presents the secret (see above), and a
record without an SPKI pin stays unbound. Use `Certificate` for key-bound membership.

## Write forwarding

A write that reaches a follower is sent to the leader over the Raft port (`POST /raft/forward`,
Bearer cluster secret), run there with `Directory::apply_forwarded`, and answered with the
leader's result, so LDAP and SCIM clients can write through any member:

```rust
let fwd = talaan_raft::forward::HttpForwarder::new(cluster.clone(), secret.clone(), ca_pem)?;
let dir = Directory::new(/* ... */).with_consensus(cluster.consensus()).with_forwarder(Arc::new(fwd));
// next to http::router on the Raft listener:
let access = cluster.access();
let app = talaan_raft::http::router(raft, secret.clone(), access.clone())
    .merge(talaan_raft::forward::router(dir, secret, access));
```

- A retry happens only when the leader certainly did not run the write (the connection was
  refused, or a member answered "not the leader"); up to 3 tries.
- Sent but no answer (a timeout or reset): the write may or may not have been applied, so it is
  reported as `Unavailable("… may or may not …")` and never retried, so it can't land twice.
- No reachable leader within about 3 s: `Unavailable("no leader reachable")`.
- Every request uses a fresh connection, so a dead leader shows up as "refused" rather than as a
  half-used pooled connection. With TLS that costs a handshake per forwarded write: fine for
  directory write rates, and it is what keeps "refused" a safe reason to retry.
- The leader trusts the follower's `who` because of the cluster secret (the same trust as
  `/raft/append`): keep the Raft port on TLS and inside your network.
- `forward` blocks: call Directory writes from a blocking thread (`spawn_blocking`), as every
  Talaan adapter does, never from an async task.

## Compaction

`Cluster::compact(before)` cuts the directory's history on every member at the same point. It runs on the leader and
cuts one window at a time: each window is one `Entry::Compact` log entry (`{"compact":{"before":N}}`), and no window
moves the scan point more than `COMPACT_WINDOW` (1000) sequence numbers. The leader picks each window and writes it
into the entry, so every member applies the same cut. It returns `CompactStep { scanned, done }`; call it again
until `done`. The call that reaches the cut also asks for one snapshot of the cut; the windows before it are not snapshotted.
A call reports `done` only once that snapshot is in place. If it is not yet (a trigger declined, or the wait timed out),
the call returns `done: false` with the same `scanned`; call again with the same cut and it asks again. If the version
gate is what declined the snapshot, the call is refused as any window is.

Snapshot bodies live in `snapshots.redb`, next to `raft.redb`, in the data directory. A file-level copy (backup or restore)
must include both files together. The first start after the upgrade builds a snapshot at open from the state the stored
record describes. While a new body is staged the disk holds about two snapshot bodies at once. A downgrade to 0.7.1 is
only safe before any compaction cut. If an install fails after its events are stored, the member refuses applies and
builds until it restarts, which finishes the install.

Each member that takes part needs a `Compactor` (`Cluster::with_compactor`): a trait with `compact(before)` and
`compacted_scanned()`, backed by the store the `Directory` uses. A cut waits until every member reports a compactor,
and a member without one halts when it applies a Compact entry. `compact` is refused while a membership change is
uncommitted, the version gate does not pass, or its read barrier loses quorum or does not settle within 10 s; on a member that is not
(or stops being) the leader it returns `NotLeader` with the leader when known.

A snapshot carries the cut. Snapshot format 3 holds `compacted_before`, the revoked set and the kept events under
`kept`. A member running talaan 0.7.1 refuses format 3 rather than install it without the cut, and a member whose history was
compacted refuses formats 1 and 2. Built for talaan 0.8.0.

## From an existing server

`talaan_raft::seed(&cluster, member, &old_store)` on the first member: it forms a cluster of one,
replays the old server's log through Raft (same change numbers and times, so history and time
travel carry over), and is safe to re-run. Then add the other members (`POST /raft/members`);
they copy the data. Run it before the server takes client writes. Compacted logs can't seed.

Known limit: a snapshot is the whole event log in one message. A member accepts it up to `http::DEFAULT_BODY_LIMIT`
(64 MiB; library users set another with `http::router_with_body_limit`; the Talaan server from 0.5.1 with
`[cluster] max_message_mib`) and holds it about three times in memory while installing it. At the limit that is about
230 MiB (3 × 64 MiB plus ~35 MiB at rest), plus 19 MiB for each password check running at the time, so a 256 MiB
memory limit leaves little room: give members 512 MiB once the log nears 64 MiB.

When a snapshot is larger than a member accepts, the leader logs an error naming the member, the size and
`cluster.max_message_mib`, and that member stays behind (`talaan cluster status` shows it). Raise the limit and the
memory on every member; re-adding the member does not help, as it needs the same snapshot. Streaming snapshots,
without these limits, are planned.

```toml
[dependencies]
talaan-raft = "0.7"
```

License: Apache-2.0
