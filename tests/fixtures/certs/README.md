# Test-only certificates

Every key and certificate in this directory is test material, generated with openssl for the
`tests/certs.rs` suite: a root CA, a server leaf for localhost, and member leaves (ids 7) with URI SANs
`urn:talaan:6f1c2f5e-8d7a-4c3b-9a21-0e5d7b8c9a10:member:<id>`. None is used by any deployment. They
expire in about 100 years so the suite does not depend on the clock. Do not reuse them.
