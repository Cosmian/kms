## Bug Fixes

- KMIP batches: a `Data` given as a Data Enumeration or an Integer (KMIP 2.1 §7.9) now designates the Data output of an earlier item of the batch, Ephemeral items included. It used to be read as a single byte and the operation succeeded on it. A reference that designates nothing, or one on an operation without a `Data` field, fails its item with `Invalid_Field`; on a bare operation it returns `Invalid_Field`, and in KMIP 1.x `Invalid_Message` ([#1852](https://github.com/Cosmian/kms/issues/1852)).
