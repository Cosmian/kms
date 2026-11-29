## Bug Fixes

### CLI

- Fix `ckms cc access-structure add-dimension`: `--attributes` rejected every value (it deserialized a Rust `Result`
  instead of the documented JSON array), so the subcommand introduced in 5.30.0 could not be used. It now takes a
  JSON array of `{"name": ..., "hint": ...}` objects.

## Testing

### CLI

- Add `ckms` binary tests for `cc access-structure add-dimension` (anarchic and hierarchical, selection by key id and
  by tag, duplicate dimension, missing key selector, malformed `--attributes`) and for `bench --cek-switch` (extra
  `--cek-switch-url`, algorithm, missing key ids, `--cek-switch-at` outside the measurement window, report files).
