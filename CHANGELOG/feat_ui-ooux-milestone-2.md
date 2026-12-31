## Features

### Web UI

- Locate Master-Detail workspace (`/ui/locate`): upgraded Locate in place with a closed-by-default Ant Design `Splitter` (`Drawer` fallback when the results area is narrower than `680 px`) and a sticky 5-tab inspector (`Crypto` reusing `<CryptoActionPanel>` with per-verb `Deactivated`/`Compromised` decrypt & verify support and hex-decoded authentication data, grouped readable `Attributes` decoding `CryptographicUsageMask` into words alongside X.509 certificate `Valid from` / `Expires` / `Subject` / `Issuer` / hex `Serial number`, inline `Rotation` policy editor, `Access`, and `Lifecycle` honoring the `x-cosmian-disabled` flag with a `Disabled` tag, contextual `Archive` / `Recover`, KMIP revocation reasons, and state-aware `Re-key` / `Revoke` / `Destroy` confirmations).
- Locate table & navigation: added keyboard-focusable `UID` buttons (`Shift+F10` / `ContextMenu` opens the single shared context menu), cancellable progressive detail loading on filter/sort (including across `Load more` batches), left-pinned column customization (`localStorage`, capped at 3 pinned columns with `UID` fixed first), UID prefill on linked action forms, and live server re-validation when returning to Locate.

## Testing

- Added Rust unit tests for WASM X.509 certificate summary extraction (`wasm.rs`), Vitest unit suites (`locate-columns.test.ts`, `LocateLifecycleRegression.test.tsx`, `LocateAttributesAndCert.test.tsx`, `LocateLayoutAndFilter.test.tsx`, `LocateRound2Regressions.test.tsx`, `LocatePrefillAndToast.test.tsx`), and end-to-end Playwright coverage in `locate-workspace.spec.ts`.
