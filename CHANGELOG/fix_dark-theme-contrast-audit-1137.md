## Bug Fixes

- Web UI dark theme: explicit AntD tokens for placeholder, help/description, link, disabled, border, primary and menu colours so every dark text/background pair meets WCAG AA (4.5:1 text, 3:1 UI borders); palette moved to `ui/src/theme/darkTokens.ts` (#1137).

## Testing

- Added Vitest `dark-theme-contrast.test.ts` computing the contrast ratio of every dark token pair.
