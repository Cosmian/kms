## Build

- Docker images ship curl 8.24.0 instead of nixpkgs' 8.23.0, which Grype flags with High CVEs fixed in 8.24.0 (CVE-2026-124334 and others).
- The static server package build runs the CMC, CMS and TSA tests with the `openssl` command of its OpenSSL build on `PATH`.
