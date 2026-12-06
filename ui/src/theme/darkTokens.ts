import { theme, type ThemeConfig } from "antd";

/**
 * Dark-theme palette and AntD config: single source of truth for App.tsx and the
 * WCAG AA contrast test (`tests/unit/dark-theme-contrast.test.ts`), which checks the
 * *resolved* AntD tokens (the dark algorithm re-derives seeds such as `colorPrimary`).
 */
const DARK_PALETTE = {
    bg: "#161923" /* mdBook navy --bg: page/layout */,
    card: "#1f2432" /* elevated card surface */,
    elevated: "#282d3f" /* mdBook navy --sidebar-bg: sider, popups */,
    menuHover: "#2d334f",
    menuSelected: "#3a4155",
    text: "#bcbdd0" /* mdBook navy --fg */,
    textSecondary: "#9fa0b8" /* help/description text; AntD derives ~#666979 (2.84:1) */,
    textPlaceholder: "#9fa0b8" /* AntD derives ~#464a5a (1.75:1) */,
    textDisabled: "#8c90a6" /* exempt from WCAG, kept readable */,
    menuText: "#c8c9db",
    link: "#6cc0ee" /* seed (AntD derives ~#5fa6cd, 5.1:1 on elevated) */,
    primaryText: "#ff9a75" /* orange as text on dark surfaces (>= 4.5:1) */,
    primary: "#f14611" /* develop: Cosmian primary orange */,
    onPrimary: "#161923" /* ink on primary/danger fills (white would be < 4.5:1) */,
    primaryLight: "#ff9d7b" /* menu hover / link hover */,
    primaryLighter: "#ff9873" /* selected menu item */,
    error: "#ff8f8f" /* seed: AntD derives ~#dc7d7d */,
    border: "#7a829a" /* control borders: 3:1 non-text contrast */,
    split: "#3a4155" /* decorative dividers (exempt) */,
} as const;

const D = DARK_PALETTE;

export const DARK_THEME: ThemeConfig = {
    algorithm: theme.darkAlgorithm,
    token: {
        colorPrimary: D.primary /* develop orange: fills only */,
        colorPrimaryText: D.primaryText,
        colorPrimaryTextHover: D.primaryLight,
        colorPrimaryTextActive: D.primaryLighter,
        colorInfo: D.link,
        colorLink: D.link,
        colorLinkHover: D.primaryLight,
        colorTextBase: D.text,
        colorTextSecondary: D.textSecondary,
        colorTextDescription: D.textSecondary /* form help text */,
        colorTextPlaceholder: D.textPlaceholder,
        colorTextDisabled: D.textDisabled,
        colorBgBase: D.bg,
        colorBgLayout: D.bg,
        colorBgContainer: D.card,
        colorBgElevated: D.elevated,
        colorBorder: D.border,
        colorSplit: D.split,
        colorError: D.error,
        fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif",
    },
    components: {
        Layout: {
            headerBg: D.bg,
            footerPadding: "5px 50px",
            triggerBg: D.elevated,
            triggerColor: D.menuText,
        },
        Menu: {
            darkItemBg: D.elevated,
            darkItemColor: D.menuText,
            darkItemHoverBg: D.menuHover,
            darkItemHoverColor: D.primaryLight,
            darkItemSelectedBg: D.menuSelected,
            darkItemSelectedColor: D.primaryLighter,
            darkSubMenuItemBg: D.card,
        },
        Form: {
            itemMarginBottom: 40,
        },
        Button: {
            primaryShadow: "none",
            dangerShadow: "none",
            /* Same orange fill as on develop / the light theme logo; ink label keeps >= 4.5:1 */
            colorPrimary: "#f14611",
            colorPrimaryHover: "#f97850",
            colorPrimaryActive: "#f14611",
            primaryColor: "#1a1a1a",
            dangerColor: D.onPrimary,
        },
        /* Recessed fields: darker than the card so inputs read as interactive, not as static content */
        Input: { colorBgContainer: D.bg },
        InputNumber: { colorBgContainer: D.bg },
        Select: {
            colorBgContainer: D.bg,
            optionSelectedBg: D.primary,
            optionSelectedColor: D.onPrimary,
            colorIcon: D.primaryText,
        },
        Card: {
            colorBgContainer: D.card,
            borderRadiusLG: 8,
        },
        Switch: {
            trackHeight: 32,
            handleSize: 28,
        },
    },
};
