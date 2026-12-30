## Features

### Web UI

- Create forms and unified `/ui/create-import`: collapsed rare KMIP creation and rotation attributes behind a shared disclosure (`forceRender: true`) across key creation forms, and added a unified Create / Import page covering Symmetric, RSA, Elliptic Curve, PQC, Certificate import, and non-FIPS OpenPGP and FPE flows with fail-closed FIPS gating and `Create`-permission gating (disabled once `/access/create` denies creation).
- Verb-first `/ui/crypto-studio` and shared `<CryptoActionPanel>`: added a verb-first cryptographic workspace (`Encrypt`, `Decrypt`, `Sign`, `Verify`, `Encapsulate`, `Decapsulate`, `MAC`, `Hash`) keeping KEM encapsulation/decapsulation distinct from encryption, with linked counterpart-key round-trips, dynamic FPE alphabet/tweak fields, and keyless hashing.

## Testing

- Added unit tests for key capability resolution, linked counterpart lookup, and shared FPE helpers (`key-capabilities.test.ts`), and end-to-end Playwright coverage in `unified-surfaces.spec.ts`.
