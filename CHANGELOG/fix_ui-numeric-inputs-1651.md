## Bug Fixes

### Web UI

- Reject non-numeric or trailing-character inputs (such as `"abc"`, `"12abc"`, or decimals in integer mode) in the Tokenize Aggregate Number, Scale Number, and Noise forms instead of truncating or sending `null` ([#1651](https://github.com/Cosmian/kms/issues/1651)).
- Ignore whitespace-only optional FPE key IDs and rotation keyset names, and restrict rotation policy interval/offset inputs to integers ([#1651](https://github.com/Cosmian/kms/issues/1651)).
