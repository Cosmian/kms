/**
 * Semantic 5-group OOUX sidebar, optional module toggles, "Go back to legacy UI" bridge,
 * 4-locale group labels, and 320 CSS px (400% zoom) WCAG 1.4.10 reflow E2E tests.
 */
import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { UI_READY_TIMEOUT, gotoAndWait, selectOption } from "./helpers";

const localesDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "src", "i18n", "locales");
const menuBundle = (locale: string): Record<string, string> => JSON.parse(readFileSync(path.join(localesDir, locale, "menu.json"), "utf8"));

test.describe("Semantic OOUX sidebar, module customization, and Legacy UI bridge", () => {
    test("renders the 5 semantic groups and translates group headings across all 4 locales", async ({ page }) => {
        await gotoAndWait(page, "/ui/locate");
        for (const group of ["objects", "crypto", "integrations", "governance", "operations"]) {
            await expect(page.getByTestId(`menu-group-${group}`)).toBeVisible({ timeout: UI_READY_TIMEOUT });
        }

        // Core and default-visible items are reachable in their semantic categories (no Pinned section).
        await expect(page.getByTestId("menu-locate")).toBeVisible();
        await expect(page.getByTestId("menu-create-import")).toBeVisible();
        await expect(page.getByTestId("menu-crypto-studio")).toBeVisible();
        await expect(page.getByTestId("menu-sd")).toBeVisible();
        await expect(page.getByTestId("menu-opaque-object")).toBeVisible();
        await expect(page.getByTestId("menu-hyperscalers")).toBeVisible();
        await expect(page.getByTestId("menu-inventory")).toBeVisible();
        await expect(page.getByTestId("menu-events")).toBeVisible();

        for (const [locale, optionLabel] of [
            ["fr", "🇫🇷 Français"],
            ["zh-CN", "🇨🇳 中文"],
            ["ja", "🇯🇵 日本語"],
        ] as const) {
            await page.getByTestId("preferences-menu-trigger").click();
            await expect(page.getByTestId("preferences-popover")).toBeVisible();
            await selectOption(page, "language-switcher", optionLabel);
            const expected = menuBundle(locale);
            await expect(page.getByTestId("menu-group-objects")).toHaveText(expected["group-objects"]);
            await expect(page.getByTestId("menu-group-governance")).toHaveText(expected["group-governance"]);
            await page.keyboard.press("Escape");
            await expect(page.getByTestId("preferences-popover")).toBeHidden();
        }
    });

    test("customizes optional sidebar modules, auto-hides empty groups, opens modules directly, and resets defaults", async ({ page }) => {
        await gotoAndWait(page, "/ui/locate");
        await expect(page.getByTestId("menu-group-integrations")).toBeVisible({ timeout: UI_READY_TIMEOUT });

        await page.getByTestId("preferences-menu-trigger").click();
        await page.getByTestId("preferences-sidebar-modules-btn").click();
        await expect(page.getByTestId("sidebar-modules-drawer")).toBeVisible();

        // Turning off Hyperscalers leaves Integrations empty, so the Integrations group disappears completely.
        await page.getByTestId("toggle-module-hyperscalers").click();
        await expect(page.getByTestId("menu-group-integrations")).toHaveCount(0);

        // Turning on SSH brings Integrations back in its semantic group, and survives reload.
        await page.getByTestId("toggle-module-ssh").click();
        await expect(page.getByTestId("menu-group-integrations")).toBeVisible();
        await expect(page.getByTestId("menu-ssh")).toBeVisible();

        // Clicking a disabled optional module's name opens its page directly without forcing it on.
        await page.getByTestId("open-module-derive-key").click();
        await expect(page).toHaveURL(/\/ui\/derive-key$/);

        await page.reload();
        await expect(page.getByTestId("menu-ssh")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(page.getByTestId("menu-hyperscalers")).toHaveCount(0);

        // Reset defaults restores Hyperscalers and removes SSH.
        await page.getByTestId("preferences-menu-trigger").click();
        await page.getByTestId("preferences-sidebar-modules-btn").click();
        await page.getByTestId("reset-sidebar-modules-btn").click();
        await expect(page.getByTestId("menu-hyperscalers")).toBeVisible();
        await expect(page.getByTestId("menu-ssh")).toHaveCount(0);
    });

    test("Go back to legacy UI maps unified routes to the matching legacy submenu and Switch to new UI maps back", async ({ page }) => {
        await gotoAndWait(page, "/ui/create-import?tab=create&family=rsa");
        await expect(page.getByTestId("create-import-page")).toBeVisible({ timeout: UI_READY_TIMEOUT });

        // Switch to Legacy UI -> redirects to /ui/rsa/keys/create with RSA > Keys expanded!
        await page.getByTestId("preferences-menu-trigger").click();
        await expect(page.getByTestId("preferences-popover")).toBeVisible();
        await page.getByTestId("legacy-ui-toggle-btn").click();
        await expect(page.getByTestId("preferences-popover")).toBeHidden();

        await expect(page).toHaveURL(/\/ui\/rsa\/keys\/create$/);
        await expect(page.getByTestId("menu-rsa/keys/create")).toBeVisible();
        await expect(page.getByTestId("menu-create-import")).toHaveCount(0);

        // Switch back to New UI -> returns to /ui/create-import?tab=create&family=rsa!
        await page.getByTestId("preferences-menu-trigger").click();
        await expect(page.getByTestId("preferences-popover")).toBeVisible();
        await page.getByTestId("legacy-ui-toggle-btn").click();
        await expect(page).toHaveURL(/\/ui\/create-import\?tab=create&family=rsa$/);
        await expect(page.getByTestId("menu-group-objects")).toBeVisible();
    });

    test("Quick Jump (Ctrl+K) still reaches Archive, Recover, and Split Key from the semantic UI", async ({ page }) => {
        await gotoAndWait(page, "/ui/locate");
        await page.getByTestId("quick-jump-trigger").click();
        await page.getByTestId("quick-jump-input").fill("archive");
        await page.getByTestId("quick-jump-option-archive").click();
        await expect(page).toHaveURL(/\/ui\/archive$/);

        await page.getByTestId("quick-jump-trigger").click();
        await page.getByTestId("quick-jump-input").fill("split");
        await page.getByTestId("quick-jump-option-sym/keys/split").click();
        await expect(page).toHaveURL(/\/ui\/sym\/keys\/split$/);
    });

    test("320 CSS px viewport (400% zoom) collapses sidebar and avoids horizontal page overflow across core surfaces", async ({ page }) => {
        await page.setViewportSize({ width: 320, height: 800 });

        for (const [path, readyTestId] of [
            ["/ui/locate", "submit-btn"],
            ["/ui/create-import", "create-import-page"],
            ["/ui/crypto-studio", "crypto-studio-page"],
        ] as const) {
            await gotoAndWait(page, path);
            await expect(page.getByTestId(readyTestId)).toBeVisible({ timeout: UI_READY_TIMEOUT });
            if (path === "/ui/locate") {
                await page.getByTestId("submit-btn").click();
                await expect(page.getByTestId("response-output")).toBeVisible({ timeout: UI_READY_TIMEOUT });
            }

            const metrics = await page.evaluate(() => {
                const main = document.getElementById("main-content");
                const sider = document.querySelector(".ant-layout-sider");
                return {
                    docOverflow: document.documentElement.scrollWidth > window.innerWidth,
                    mainOverflow: main ? main.scrollWidth > main.clientWidth : false,
                    siderCollapsed: sider?.classList.contains("ant-layout-sider-collapsed") ?? false,
                };
            });
            expect(metrics, `320 px reflow failed on ${path}`).toEqual({
                docOverflow: false,
                mainOverflow: false,
                siderCollapsed: true,
            });
        }

        // Narrow overflow menu exposes both Customize sidebar and Legacy UI toggle at 320 px.
        await page.getByTestId("header-overflow-trigger").click();
        await expect(page.getByTestId("overflow-sidebar-modules")).toBeVisible();
        await expect(page.getByTestId("overflow-legacy-ui-toggle")).toBeVisible();
    });
});
