## Build

- Web UI: override `ws` to `^8.23.0` (GHSA-37g9-w4hg-h9qr, memory exhaustion through unbounded automatic pong responses); the lock file now resolves `ws@8.23.0`.
- Windows UI builds (`windows_ui.ps1`, `test_ui.ps1`): install with `pnpm --package-import-method=copy` so that `tsc -b` no longer fails with TS6231 when the runner volume is ReFS.
