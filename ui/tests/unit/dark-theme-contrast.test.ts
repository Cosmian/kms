import { theme } from "antd";
import { describe, expect, it } from "vitest";
import { DARK_THEME } from "../../src/theme/darkTokens";
import { LIGHT_THEME } from "../../src/theme/lightTokens";

type Rgb = [number, number, number];

/** Parses #rrggbb or rgba(r,g,b,a) and composites it over `over`. */
const resolve = (color: string, over: Rgb): Rgb => {
    if (color.startsWith("#")) {
        return [1, 3, 5].map((i) => parseInt(color.slice(i, i + 2), 16)) as Rgb;
    }
    const [r, g, b, a = 1] = (color.match(/[\d.]+/g) ?? []).map(Number);
    return [r, g, b].map((c, i) => c * a + over[i] * (1 - a)) as Rgb;
};

const luminance = (rgb: Rgb): number => {
    const [r, g, b] = rgb.map((v) => {
        const c = v / 255;
        return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};

const contrast = (fg: string, bg: string): number => {
    const back = resolve(bg, [0, 0, 0]);
    const [hi, lo] = [luminance(resolve(fg, back)), luminance(back)].sort((a, b) => b - a);
    return (hi + 0.05) / (lo + 0.05);
};

// Resolved AntD tokens: the dark algorithm re-derives seeds (e.g. colorPrimary), so test the result.
const t = theme.getDesignToken(DARK_THEME);
const c = DARK_THEME.components ?? {};
const surfaces = { page: t.colorBgLayout, card: t.colorBgContainer, elevated: t.colorBgElevated };

/** [name, foreground, background, minimum ratio]: 4.5 text, 3 UI components / disabled. */
const pairs: Array<[string, string, string, number]> = [
    ...Object.entries(surfaces).flatMap(([s, bg]): Array<[string, string, string, number]> => [
        [`text on ${s}`, t.colorText, bg, 4.5],
        [`secondary text on ${s}`, t.colorTextSecondary, bg, 4.5],
        [`help text on ${s}`, t.colorTextDescription, bg, 4.5],
        [`placeholder on ${s}`, t.colorTextPlaceholder, bg, 4.5],
        [`link on ${s}`, t.colorLink, bg, 4.5],
        [`link hover on ${s}`, t.colorLinkHover, bg, 4.5],
        [`primary text on ${s}`, t.colorPrimaryText, bg, 4.5],
        [`error on ${s}`, t.colorError, bg, 4.5],
        [`disabled text on ${s}`, t.colorTextDisabled, bg, 3],
        [`border on ${s}`, t.colorBorder, bg, 3],
    ]),
    ["input border on field surface", t.colorBorder, String(c.Input?.colorBgContainer), 3],
    ["input text on field surface", t.colorText, String(c.Input?.colorBgContainer), 4.5],
    ["input placeholder on field surface", t.colorTextPlaceholder, String(c.Input?.colorBgContainer), 4.5],
    ["primary button label", String(c.Button?.primaryColor), String(c.Button?.colorPrimary), 4.5],
    ["primary button label (hover)", String(c.Button?.primaryColor), String(c.Button?.colorPrimaryHover), 4.5],
    ["primary button label (active)", String(c.Button?.primaryColor), String(c.Button?.colorPrimaryActive), 4.5],
    ["danger button label", String(c.Button?.dangerColor), t.colorError, 4.5],
    ["select selected option", String(c.Select?.optionSelectedColor), String(c.Select?.optionSelectedBg), 4.5],
    ["menu item", String(c.Menu?.darkItemColor), String(c.Menu?.darkItemBg), 4.5],
    ["menu item hover", String(c.Menu?.darkItemHoverColor), String(c.Menu?.darkItemHoverBg), 4.5],
    ["menu item selected", String(c.Menu?.darkItemSelectedColor), String(c.Menu?.darkItemSelectedBg), 4.5],
    ["sider trigger icon", String(c.Layout?.triggerColor), String(c.Layout?.triggerBg), 4.5],
];

describe("dark theme WCAG AA contrast", () => {
    it.each(pairs)("%s (%s on %s) >= %s:1", (_name, fg, bg, min) => {
        expect(contrast(fg, bg)).toBeGreaterThanOrEqual(min);
    });
});

describe("light theme: brand-orange fills keep text readable", () => {
    const lt = theme.getDesignToken(LIGHT_THEME);
    const lc = LIGHT_THEME.components ?? {};
    const white = "#ffffff";
    const lightPairs: Array<[string, string, string, number]> = [
        ["link", lt.colorLink, white, 4.5],
        ["link hover", lt.colorLinkHover, white, 4.5],
        ["link active", lt.colorLinkActive, white, 4.5],
        ["primary text", lt.colorPrimaryText, white, 4.5],
        ["primary text hover", lt.colorPrimaryTextHover, white, 4.5],
        ["primary text active", lt.colorPrimaryTextActive, white, 4.5],
        ["selected menu item", String(lc.Menu?.itemSelectedColor), white, 4.5],
        ["selected tab", String(lc.Tabs?.itemSelectedColor), white, 4.5],
        ["tab hover", String(lc.Tabs?.itemHoverColor), white, 4.5],
        ["primary button label", "#ffffff", lt.colorPrimary, 4.5],
        ["primary button label (hover)", "#ffffff", lt.colorPrimaryHover, 4.5],
    ];
    it.each(lightPairs)("%s", (_name, fg, bg, min) => {
        expect(contrast(fg, bg)).toBeGreaterThanOrEqual(min);
    });
});
