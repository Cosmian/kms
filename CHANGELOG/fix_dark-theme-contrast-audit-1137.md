## Bug Fixes

- Web UI dark theme: explicit AntD tokens for placeholder, help/description, link, disabled, border, primary and menu colours so every dark text/background pair meets WCAG AA (4.5:1 text, 3:1 UI borders); palette and `DARK_THEME` live in `ui/src/theme/darkTokens.ts`; the default and `eviden` branding dark primary is now `#ff9a75` (#1137).

## Testing

- Added Vitest `dark-theme-contrast.test.ts` asserting WCAG AA on the resolved dark AntD tokens.
