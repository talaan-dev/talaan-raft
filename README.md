# talaan-raft

Automatic failover for Talaan: three or five directory servers form one Raft cluster.

Part of [Talaan](https://github.com/talaan-dev/talaan), a lightweight LDAPv3 + SCIM directory server with a full
change history. The leader validates each write; a majority agrees on it through
[openraft](https://github.com/databendlabs/openraft); every member applies it. If the leader dies, the others elect a
new one in about a second, and no acknowledged write is lost. Writes sent to a follower get an LDAP referral to the
leader. See [DESIGN.md](DESIGN.md).

Status: in development (in-process cluster tested; HTTP transport and `talaan cluster` CLI next).

License: Apache-2.0
