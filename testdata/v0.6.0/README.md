# Golden fixtures: talaan-raft 0.6.0 storage and wire bytes

These are bytes written by talaan-raft 0.6.0, the crate that talaan 0.7.1 ships. They pin the
0.7.1 format so the current code must read them and write the same bytes for the same content.

- Source: the `v0.6.0` tag (`028ee77`), built with openraft 0.10.2 (the version talaan 0.7.1
  resolves; the tag's own lock has 0.10.1).
- How: `capture-test.rs.txt` is the temporary test that produced them. It starts a one-member
  cluster on a temporary directory, writes a few directory changes, takes a snapshot, stops the
  member, and copies the raw bytes from `raft.redb` (log rows, `meta` records) and the snapshot body.
- Files: `log_NNN_v071.json` are the Raft log rows (index 0 is the membership, 1 blank, 2 to 7 batches);
  `meta_*_v071.json` are the `meta` table records; `snapshot_data_v071.json` is the snapshot body (format
  1, no `format` key); `status_v071.json` is the `/raft/status` body of 0.7.1.
- Do not regenerate these from the current code: they would no longer pin 0.7.1.
