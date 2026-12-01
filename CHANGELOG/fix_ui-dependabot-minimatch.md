## Build

- Web UI: override `minimatch` to `^11.0.8` (GHSA-cf2h-pxjq-68xw, GHSA-c859-jr93-m5j4); the pre-push `npm-audit` hook now also runs when `ui/src` TypeScript/React files change.
