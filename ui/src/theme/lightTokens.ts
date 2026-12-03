import { theme, type ThemeConfig } from "antd";

/**
 * Light-theme AntD config. `colorPrimary` is the Cosmian brand orange and is used for
 * fills only; every text-type token keeps the darker #c73f1b (>= 4.5:1 on white).
 * Checked by `tests/unit/dark-theme-contrast.test.ts`.
 */
export const LIGHT_THEME: ThemeConfig = {
    algorithm: theme.defaultAlgorithm,
    token: {
        colorPrimary: "#f14611" /* Cosmian brand orange — fills only (buttons, switches, selection) */,
        /* Text-type tokens keep the darker shade: eviden.css --cosmian-accent-dark (>= 4.5:1 on white) */
        colorLink: "#c73f1b",
        colorLinkHover: "#a83414",
        colorLinkActive: "#a83414",
        colorPrimaryText: "#c73f1b",
        colorPrimaryTextHover: "#a83414",
        colorPrimaryTextActive: "#a83414",
        colorText: "#1a1a1a" /* Eviden brand ink — matches eviden.css --cosmian-dark */,
        fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif",
    },
    components: {
        Layout: {
            headerBg: "#ffffff",
            footerPadding: "5px 50px",
            /* Sider collapse trigger: transparent (matches sidebar bg) + accessible dark icon (≥4.5:1) */
            triggerBg: "#fafafa",
            triggerColor: "#595959",
        },
        Card: {
            colorBgContainer: "#ffffff",
            borderRadiusLG: 8,
        },
        Form: {
            itemMarginBottom: 40,
        },
        Switch: {
            trackHeight: 32,
            handleSize: 28,
        },
        Tabs: {
            itemColor: "#1a1a1a",
            itemHoverColor: "#a83414",
            itemSelectedColor: "#c73f1b",
            itemActiveColor: "#a83414",
        },
        Menu: {
            itemSelectedColor: "#c73f1b",
        },
        Button: {
            primaryColor: "#1a1a1a" /* white on #f14611 is ~2.9:1; ink is ~7:1 */,
            defaultHoverBorderColor: "#50767a" /* darkened teal (>= 4.5:1 on white) */,
            defaultHoverColor: "#50767a",
        },
    },
};
