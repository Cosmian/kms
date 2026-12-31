## Features

### Web UI

- Locate Master-Detail workspace (`/ui/locate`): upgraded Locate in place with a closed-by-default Ant Design `Splitter` (`< 1024 px` `Drawer` fallback), a 5-tab inspector (`Crypto` reusing `<CryptoActionPanel>`, `Attributes`, inline `Rotation` policy editor, `Access`, and `Lifecycle` with a single contextual `Archive` / `Recover` toggle), a single shared right-click context menu, a deferred client-side quick filter, `AbortController` cancellation on pagination/unmount, and left-pinned column customization (`localStorage`, capped at 3 pinned columns with `UID` fixed first).

## Testing

- Added unit tests for Locate column locking/reordering/normalization (`locate-columns.test.ts`) and end-to-end Playwright coverage in `locate-workspace.spec.ts`.
