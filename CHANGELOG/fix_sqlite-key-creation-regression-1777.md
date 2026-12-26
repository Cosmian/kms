## Bug Fixes

### Database

- SQLite: restore key-creation throughput lost to the Locate attribute index. A create now commits only its `objects` and `tags` rows; its `object_attributes` rows are written in batches, about 100 ms later, as soon as 512 objects wait, and always before a Locate that filters on an indexed attribute in the same KMS process (a Locate by tags, owner or state does not wait). The SPIRE transit encrypt, decrypt and sign and the SPIRE PKI CA-key lookups now search by tag only, so they never wait for the batch while keys are being created. Another KMS process sharing the SQLite file finds a new object in Locate about 100 ms after its create; rows still waiting when the process stops are rebuilt at the next start ([#1777](https://github.com/Cosmian/kms/issues/1777))

---

Refs #1777
