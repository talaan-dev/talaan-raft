# talaan-raft

Automatic failover for Talaan: three or five directory servers form one Raft cluster.

**Docs:** [A cluster with automatic failover](https://talaan-dev.github.io/docs/guides/replication.html#a-cluster-with-automatic-failover-raft).
Built into the `talaan` server (`[cluster]`, or the chart's `cluster.enabled`); this crate is for embedding.

Part of [Talaan](https://github.com/talaan-dev/talaan), a lightweight LDAPv3 + SCIM directory server with a full
change history. The leader validates each write; a majority agrees on it through
[openraft](https://github.com/databendlabs/openraft); every member applies it. If the leader dies, the others elect a
new one in about a second, and no acknowledged write is lost. Writes sent to a follower get an LDAP referral to the
leader. See [DESIGN.md](DESIGN.md).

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

## From an existing server

`talaan_raft::seed(&cluster, member, &old_store)` on the first member: it forms a cluster of one,
replays the old server's log through Raft (same change numbers and times, so history and time
travel carry over), and is safe to re-run. Then add the other members (`POST /raft/members`);
they copy the data. Run it before the server takes client writes. Compacted logs can't seed.

Known limit: snapshots are held in memory (fine up to ~100k changes).

```toml
[dependencies]
talaan-raft = "0.4.0"
```

License: Apache-2.0
