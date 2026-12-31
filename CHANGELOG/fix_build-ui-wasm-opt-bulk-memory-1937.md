## Build

### UI
- `mise run build:ui` and `pnpm run build` no longer fail in `wasm-opt` with "Bulk memory operations require bulk memory": `ui/scripts/sync-wasm.mjs` now passes `--enable-bulk-memory --enable-nontrapping-float-to-int`, the flags the Nix UI build already uses ([#1937](https://github.com/Cosmian/kms/issues/1937))
- `mise run build:ui` no longer fails on macOS when linking the WASM package with `rust-lld: unknown argument: -F…`: the task clears the macOS framework flags from `RUSTFLAGS` and `LDFLAGS` before `pnpm run build`, as `build:wasm` already does ([#1937](https://github.com/Cosmian/kms/issues/1937))
- The Web UI build requires Node.js 22.12 or later: `ui/package.json` declares it in `engines`, and the MISE tasks that run pnpm stop at once with a clear message on an older Node.js instead of failing later in the Vitest unit tests ([#1937](https://github.com/Cosmian/kms/issues/1937))

---

Closes #1937
