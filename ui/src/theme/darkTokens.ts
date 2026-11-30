/**
 * Dark-theme palette: single source of truth for App.tsx (AntD `darkTheme`) and
 * the WCAG AA contrast test (`tests/unit/dark-theme-contrast.test.ts`).
 * Every foreground/background pair a screen can render must be listed in
 * `DARK_CONTRAST_PAIRS`; add the pair there when adding a token.
 */
export const DARK_PALETTE = {
    bg: "#161923" /* mdBook navy --bg: page/layout */,
    card: "#1f2432" /* elevated card surface */,
    elevated: "#282d3f" /* mdBook navy --sidebar-bg: sider, popups */,
    menuHover: "#2d334f",
    menuSelected: "#3a4155",
    text: "#bcbdd0" /* mdBook navy --fg */,
    textSecondary: "#9fa0b8" /* help/description text; AntD would derive ~#666979 (2.84:1) */,
    textPlaceholder: "#9fa0b8" /* AntD would derive ~#464a5a (1.75:1) */,
    textDisabled: "#8c90a6" /* exempt from WCAG, kept readable */,
    menuText: "#c8c9db",
    link: "#4fa8d8" /* mdBook dark link blue */,
    primary: "#ff6a3a" /* Cosmian orange, lightened to reach 4.5:1 as text on cards */,
    onPrimary: "#161923" /* ink on primary fills */,
    primaryLight: "#ff8a63" /* menu hover / lighter accent */,
    primaryLighter: "#ff9873" /* selected menu item */,
    error: "#ff6b6b",
    border: "#7a829a" /* input/control borders: 3:1 non-text contrast */,
    split: "#3a4155" /* decorative dividers (exempt) */,
} as const;

/** [name, foreground, background, minimum ratio] — 4.5 for text, 3 for UI components. */
export const DARK_CONTRAST_PAIRS: ReadonlyArray<readonly [string, string, string, number]> = (() => {
    const p = DARK_PALETTE;
    const surfaces = [p.bg, p.card, p.elevated] as const;
    const out: Array<[string, string, string, number]> = [];
    for (const bg of surfaces) {
        out.push(
            ["text", p.text, bg, 4.5],
            ["textSecondary", p.textSecondary, bg, 4.5],
            ["textPlaceholder", p.textPlaceholder, bg, 4.5],
            ["textDisabled", p.textDisabled, bg, 3],
            ["link", p.link, bg, 4.5],
            ["primary as text", p.primary, bg, 4.5],
            ["error", p.error, bg, 4.5],
            ["border", p.border, bg, 3],
        );
    }
    out.push(
        ["onPrimary on primary fill", p.onPrimary, p.primary, 4.5],
        ["menu text", p.menuText, p.elevated, 4.5],
        ["menu hover", p.primaryLight, p.menuHover, 4.5],
        ["menu selected", p.primaryLighter, p.menuSelected, 4.5],
        ["on error fill", p.onPrimary, p.error, 4.5],
    );
    return out;
})();
