/**
 * Japanese (ja) locale: language switcher, browser-language detection,
 * the stored choice taking precedence over the browser, and Ant Design's
 * own component strings following the selected locale.
 *
 * Expected labels are read from the locale bundles so the test does not pin
 * translation wording.
 */
import { expect, test } from "@playwright/test";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { UI_READY_TIMEOUT, addTag, gotoAndWait, selectOption, submitAndWaitForResponse } from "./helpers";

const localesDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "src", "i18n", "locales");
const bundle = (locale: string, namespace: string): Record<string, string> =>
    JSON.parse(readFileSync(path.join(localesDir, locale, `${namespace}.json`), "utf8"));

const LOCATE_EN = bundle("en", "menu").locate;
const LOCATE_JA = bundle("ja", "menu").locate;
const LOCATE_DE = bundle("de", "menu").locate;
const LOCATE_ES = bundle("es", "menu").locate;
const NONE_LOCATED_JA = bundle("ja", "locate").objectsLocated_other.replace("{{count}}", "0");
const NONE_LOCATED_DE = bundle("de", "locate").objectsLocated_other.replace("{{count}}", "0");
const NONE_LOCATED_ES = bundle("es", "locate").objectsLocated_other.replace("{{count}}", "0");

test.describe("default en-US browser", () => {
    test("skips lazy locale chunks on English load, then loads Japanese in place without page reload", async ({ page }) => {
        const initialScripts: string[] = [];
        const collectScript = (res: { url: () => string; request: () => { resourceType: () => string } }) => {
            if (res.request().resourceType() === "script") {
                initialScripts.push(res.url());
            }
        };
        page.on("response", collectScript);
        await gotoAndWait(page, "/ui/locate");
        const menuLocate = page.getByTestId("menu-locate");
        await expect(menuLocate).toHaveText(LOCATE_EN, { timeout: UI_READY_TIMEOUT });
        await expect(page.locator("html")).toHaveAttribute("lang", "en");
        page.off("response", collectScript);

        expect(initialScripts.some((url) => /\/bundle-[^/]+\.js(\?|$)/.test(url))).toBe(false);

        const marker = randomUUID();
        await page.evaluate((token) => {
            (window as Window & { __localeSwitchMarker?: string }).__localeSwitchMarker = token;
        }, marker);

        const switchScripts: string[] = [];
        const collectSwitchScript = (res: { url: () => string; request: () => { resourceType: () => string } }) => {
            if (res.request().resourceType() === "script") {
                switchScripts.push(res.url());
            }
        };
        page.on("response", collectSwitchScript);

        // The language switcher lives in the masthead Preferences popover.
        await page.getByTestId("preferences-menu-trigger").click();
        await selectOption(page, "language-switcher", "🇯🇵 日本語");
        await expect(menuLocate).toHaveText(LOCATE_JA);
        await expect(page.locator("html")).toHaveAttribute("lang", "ja");
        page.off("response", collectSwitchScript);

        // Switching fetched the lazy locale chunk on demand and kept the live JS runtime (no reload).
        expect(switchScripts.length).toBeGreaterThan(0);
        const markerAfterSwitch = await page.evaluate(() => (window as Window & { __localeSwitchMarker?: string }).__localeSwitchMarker);
        expect(markerAfterSwitch).toBe(marker);

        // A tag nobody uses yields an empty results table: its empty state comes from antd's ja_JP locale.
        await addTag(page, "#tags", `no-such-tag-${randomUUID()}`);
        await submitAndWaitForResponse(page);
        await expect(page.getByTestId("response-output")).toContainText(NONE_LOCATED_JA);
        // The empty-state SVG <title> carries the same text, so keep only the visible description.
        await expect(
            page
                .getByTestId("response-output")
                .getByText(/^データ(なし|がありません)$/)
                .filter({ visible: true }),
        ).toBeVisible();

        // The choice is persisted and survives a reload.
        await page.reload();
        await expect(page.getByTestId("menu-locate")).toHaveText(LOCATE_JA, { timeout: UI_READY_TIMEOUT });
    });
});

test.describe("ja-JP browser", () => {
    test.use({ locale: "ja-JP" });

    test("opens in Japanese without a stored choice", async ({ page }) => {
        await gotoAndWait(page, "/ui/locate");
        await expect(page.getByTestId("menu-locate")).toHaveText(LOCATE_JA, { timeout: UI_READY_TIMEOUT });
        await expect(page.locator("html")).toHaveAttribute("lang", "ja");
    });

    test("a stored English choice wins over the browser language", async ({ page }) => {
        await page.addInitScript(() => window.localStorage.setItem("locale", "en"));
        await gotoAndWait(page, "/ui/locate");
        await expect(page.getByTestId("menu-locate")).toHaveText(LOCATE_EN, { timeout: UI_READY_TIMEOUT });
        await expect(page.locator("html")).toHaveAttribute("lang", "en");
    });
});

test.describe("de-DE browser and German switcher", () => {
    test.use({ locale: "de-DE" });

    test("opens in German on first paint and translates Ant Design empty states", async ({ page }) => {
        await page.addInitScript(() => {
            const win = window as Window & { __firstMountLang?: string };
            const observer = new MutationObserver(() => {
                const root = document.getElementById("root");
                if (root && root.childElementCount > 0 && win.__firstMountLang === undefined) {
                    win.__firstMountLang = document.documentElement.lang;
                    observer.disconnect();
                }
            });
            observer.observe(document, { childList: true, subtree: true });
        });
        await gotoAndWait(page, "/ui/locate");
        await expect(page.getByTestId("menu-locate")).toHaveText(LOCATE_DE, { timeout: UI_READY_TIMEOUT });
        await expect(page.locator("html")).toHaveAttribute("lang", "de");
        expect(await page.evaluate(() => (window as Window & { __firstMountLang?: string }).__firstMountLang)).toBe("de");

        await addTag(page, "#tags", `no-such-tag-${randomUUID()}`);
        await submitAndWaitForResponse(page);
        await expect(page.getByTestId("response-output")).toContainText(NONE_LOCATED_DE);
        await expect(
            page
                .getByTestId("response-output")
                .getByText(/^Keine Daten$/)
                .filter({ visible: true }),
        ).toBeVisible();
    });
});

test.describe("es-ES browser and Spanish switcher", () => {
    test.use({ locale: "es-ES" });

    test("opens in Spanish on first paint and translates Ant Design empty states", async ({ page }) => {
        await page.addInitScript(() => {
            const win = window as Window & { __firstMountLang?: string; __firstLocateLabel?: string };
            const observer = new MutationObserver(() => {
                const menuLocate = document.querySelector('[data-testid="menu-locate"]');
                const text = menuLocate?.textContent?.trim();
                if (text && win.__firstLocateLabel === undefined) {
                    win.__firstMountLang = document.documentElement.lang;
                    win.__firstLocateLabel = text;
                    observer.disconnect();
                }
            });
            observer.observe(document, { childList: true, subtree: true });
        });
        await gotoAndWait(page, "/ui/locate");
        await expect(page.getByTestId("menu-locate")).toHaveText(LOCATE_ES, { timeout: UI_READY_TIMEOUT });
        await expect(page.locator("html")).toHaveAttribute("lang", "es");
        const firstPaint = await page.evaluate(() => {
            const win = window as Window & { __firstMountLang?: string; __firstLocateLabel?: string };
            return { lang: win.__firstMountLang, label: win.__firstLocateLabel };
        });
        expect(firstPaint).toEqual({ lang: "es", label: LOCATE_ES });

        await addTag(page, "#tags", `no-such-tag-${randomUUID()}`);
        await submitAndWaitForResponse(page);
        await expect(page.getByTestId("response-output")).toContainText(NONE_LOCATED_ES);
        await expect(
            page
                .getByTestId("response-output")
                .getByText(/^No hay datos$/)
                .filter({ visible: true }),
        ).toBeVisible();
    });
});
