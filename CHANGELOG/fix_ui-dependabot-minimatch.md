## Build

- Web UI: override `minimatch` to `^11.0.8` (GHSA-cf2h-pxjq-68xw, GHSA-c859-jr93-m5j4) and `cross-spawn` to `7.1.2` (GHSA-ghv9-86vm-4v8m) under an exact-version release-age exclusion in `ui/.npmrc`, to be removed once 7.1.2 is older than 7 days; the pre-push `npm-audit` hook now also runs when `ui/src` TypeScript/React files change.
