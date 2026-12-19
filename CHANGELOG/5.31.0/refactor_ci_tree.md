## Build

### Packaging

- GitHub Releases now carry only the non-FIPS packages (server and CLI binaries, APK, PKCS#11 zip, Windows executables). FIPS packages remain published on package.cosmian.com.

### CI

- `mise` no longer downloads the `usage` binary from GitHub releases at run time: the `[tools]` table is removed from `mise.toml` and bench tasks use the standard `#!/usr/bin/env bash` shebang. This fixes intermittent `Checksum mismatch` failures on the first `mise run` of a CI job. A pre-commit hook (`no-mise-tool-downloads`) prevents reintroducing it.
