## Testing

- Removed the orphan test scripts `.mise/scripts/test/cloud/test_secrets.sh` (it chained the four `test_secret_*.sh` scripts that the `test:cloud:secret-*` tasks already run) and `.mise/scripts/test/obs/test_cef.sh` (the `test:cef` task switched to `test_cef_format.sh` and the SIEM CEF tests in #1115). `mise run dev:ci-orphan-suites --strict` now also fails on a shell script under `.mise/scripts/test/` that no other tracked file names ([#1428](https://github.com/Cosmian/kms/issues/1428)).
