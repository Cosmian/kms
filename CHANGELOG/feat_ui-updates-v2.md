## Features

### Web UI

- User menu: the avatar now shows the user's initials (falling back to the user icon), and opening the menu displays a compact permissions checklist above Logout (create permission refreshed on open, Crypto Officer status via `/access/crypto_officer/status` when configured on the server, and privileged user indicator). For SPIFFE IDs the button shows the workload (last path segment), with the full ID in the menu.
- Help menu and optional tour: replaced the redundant Quick jump entry in the `?` Help menu with a **New features** item that launches an optional guided tour (central welcome card with a "Close" button, followed by four steps covering `Ctrl+K`, the utility icons, the user menu, and the footer HSM indicator — including a temporary example preview when no HSM is configured).
- White-label branding: added an optional `shortTitle` field in `branding.json` for the compact header label below `1920 px` (falling back to `logoAlt` when customized).

## Bug Fixes

### Web UI

- Footer HSM tooltip: kept each HSM instance line unwrapped on desktop while bounding width to `calc(100vw - 24px)`.
- Header branding: wide white-label logos scale down to `192 px` and long product names truncate, so the header actions stay on screen at `1024 px` and below (the shipped `cosmian`, `blank` and `example` themes overlapped the search field).

## Testing

- Unit tests for `userMenu` initials/Crypto Officer derivation (`user-menu.test.ts`), `UiTour` keyboard trap and step stability (`UiTour.test.tsx`), `HeaderActions` lazy CO loading and `Footer` HSM preview; extended Playwright `masthead.spec.ts` to cover the Help menu, user permissions and guided tour with and without HSMs.
