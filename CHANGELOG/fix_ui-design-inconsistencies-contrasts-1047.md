## Bug Fixes

- Web UI: remove per-element Tailwind/inline colours (blue/black/green button overrides, purple tags and login error, hard-coded `#bbb`/`#1677ff`) so buttons, tags and placeholders inherit the top-level AntD theme tokens (#1047).
- Web UI dark theme: Input, InputNumber and Select use the page surface instead of the card surface, so fields are visually distinct from the card; borders keep 3:1 contrast on that surface (#1047).

## Testing

- Extended Vitest `dark-theme-contrast.test.ts` with the recessed field surface pairs.
