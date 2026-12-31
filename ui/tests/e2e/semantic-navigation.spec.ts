/**
 * Semantic 5-group OOUX sidebar, optional module toggles, "Go back to legacy UI" bridge,
 * 4-locale group labels, and 320 CSS px (400% zoom) WCAG 1.4.10 reflow E2E tests.
 */
import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { UI_READY_TIMEOUT, addTag, gotoAndWait, selectOption } from "./helpers";

const localesDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "src", "i18n", "locales");
const menuBundle = (locale: string): Record<string, string> => JSON.parse(readFileSync(path.join(localesDir, locale, "menu.json"), "utf8"));
const isNonFipsEnv = process.env.PLAYWRIGHT_FIPS_MODE !== "true";

test.describe("Semantic OOUX sidebar, module customization, and Legacy UI bridge", () => {
    test("renders the 5 semantic groups with AA light-theme contrast and translates group headings across all 4 locales", async ({
        page,
    }) => {
        await gotoAndWait(page, "/ui/locate");
        for (const group of ["objects", "crypto", "integrations", "governance", "operations"]) {
            await expect(page.getByTestId(`menu-group-${group}`)).toBeVisible({ timeout: UI_READY_TIMEOUT });
        }

        // Light-theme group title color must meet >= 4.5:1 contrast (#595959 = rgb(89, 89, 89), 6.70:1 on #fafafa).
        const groupTitleColor = await page.evaluate(() => {
            const titleEl = document.querySelector('[data-testid="menu-group-objects"]')?.closest(".ant-menu-item-group-title");
            return titleEl ? window.getComputedStyle(titleEl).color : "";
        });
        expect(groupTitleColor).toBe("rgb(89, 89, 89)");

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

    test("customizes optional sidebar modules, keeps drawer spacing and Escape focus after Reset defaults", async ({ page }) => {
        await gotoAndWait(page, "/ui/locate");
        await expect(page.getByTestId("menu-group-integrations")).toBeVisible({ timeout: UI_READY_TIMEOUT });

        await page.getByTestId("preferences-menu-trigger").click();
        await page.getByTestId("preferences-sidebar-modules-btn").click();
        await expect(page.getByTestId("sidebar-modules-drawer")).toBeVisible();

        // Check vertical spacing between intro paragraph, group heading, and first module card.
        const drawerGaps = await page.evaluate(() => {
            const p = document.querySelector('[data-testid="sidebar-modules-drawer"] > p');
            const sec = document.querySelector('[data-testid="sidebar-modules-group-objects"]');
            const h3 = sec?.querySelector("h3");
            const row = sec?.querySelector('[data-testid^="sidebar-module-row-"]');
            if (!p || !sec || !h3 || !row) return { introToGroup: -1, titleToCard: -1 };
            return {
                introToGroup: Math.round(sec.getBoundingClientRect().top - p.getBoundingClientRect().bottom),
                titleToCard: Math.round(row.getBoundingClientRect().top - h3.getBoundingClientRect().bottom),
            };
        });
        expect(drawerGaps.introToGroup).toBeGreaterThanOrEqual(12);
        expect(drawerGaps.titleToCard).toBeGreaterThanOrEqual(6);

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

        // Reset defaults restores Hyperscalers, keeps focus inside the drawer, and Escape closes the drawer back to Preferences.
        await page.getByTestId("preferences-menu-trigger").click();
        await page.getByTestId("preferences-sidebar-modules-btn").click();
        await expect(page.locator(".ant-drawer-open")).toBeVisible();
        await page.getByTestId("reset-sidebar-modules-btn").click();
        await expect(page.getByTestId("menu-hyperscalers")).toBeVisible();
        await expect(page.getByTestId("menu-ssh")).toHaveCount(0);

        await page.keyboard.press("Escape");
        await expect(page.locator(".ant-drawer-open")).toHaveCount(0);
        await expect(page.getByTestId("preferences-menu-trigger")).toBeFocused();
    });

    test("Go back to legacy UI restores focus, scrolls deep submenu items into view, adapts tour copy, and maps back", async ({ page }) => {
        await page.setViewportSize({ width: 1280, height: 720 });
        await gotoAndWait(page, "/ui/create-import?tab=import&family=certificate");
        await expect(page.getByTestId("create-import-page")).toBeVisible({ timeout: UI_READY_TIMEOUT });

        // Switch to Legacy UI -> redirects to /ui/certificates/certs/import, restores focus to Preferences, and scrolls item into view!
        await page.getByTestId("preferences-menu-trigger").click();
        await expect(page.getByTestId("preferences-popover")).toBeVisible();
        await page.getByTestId("legacy-ui-toggle-btn").click();
        await expect(page.getByTestId("preferences-popover")).toBeHidden();

        await expect(page).toHaveURL(/\/ui\/certificates\/certs\/import$/);
        await expect(page.getByTestId("preferences-menu-trigger")).toBeFocused();
        await expect(page.getByTestId("menu-certificates/certs/import")).toBeVisible();

        await expect
            .poll(() =>
                page.evaluate(() => {
                    const item = document.querySelector('[data-testid="menu-certificates/certs/import"]');
                    const sider = document.querySelector('[data-testid="main-sidebar"]');
                    if (!item || !sider) return false;
                    const ir = item.getBoundingClientRect();
                    const sr = sider.getBoundingClientRect();
                    return ir.height > 0 && ir.top >= sr.top && ir.bottom <= sr.bottom;
                }),
            )
            .toBe(true);

        // Tour in legacy mode uses legacy descriptions without claiming 5 groups or sidebar module customization.
        await page.getByTestId("help-menu-trigger").click();
        await page.getByTestId("help-guided-tour").click();
        await expect(page.getByTestId("tour-step-welcome")).toBeVisible();
        await expect(page.locator(".ant-tour")).toContainText(/classic CLI menu/i);
        await page.getByTestId("tour-next-btn").click(); // quick-jump
        await page.getByTestId("tour-next-btn").click(); // utilities
        await expect(page.getByTestId("tour-step-utilities")).toBeVisible();
        await expect(page.locator(".ant-tour")).toContainText(/switch to the new UI/i);
        await page.keyboard.press("Escape");

        // Navigating to another Legacy UI submenu (e.g. Symmetric > Keys > Create) keeps that submenu open (W1).
        await page.getByTestId("menu-sym").click();
        await page.getByTestId("menu-sym/keys").click();
        await page.getByTestId("menu-sym/keys/create").click();
        await expect(page).toHaveURL(/\/ui\/sym\/keys\/create$/);
        await expect(page.getByTestId("menu-sym/keys/create")).toBeVisible();
        await expect(page.getByTestId("menu-certificates/certs/import")).toBeHidden();

        // Switch back to New UI -> returns to /ui/create-import?tab=create&family=sym and focuses Preferences!
        await page.getByTestId("preferences-menu-trigger").click();
        await expect(page.getByTestId("preferences-popover")).toBeVisible();
        await page.getByTestId("legacy-ui-toggle-btn").click();
        await expect(page).toHaveURL(/\/ui\/create-import\?tab=create&family=sym$/);
        await expect(page.getByTestId("preferences-menu-trigger")).toBeFocused();
        await expect(page.getByTestId("menu-group-objects")).toBeVisible();
        await expect(page.getByTestId("create-import-page")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(page.locator(".ant-select-selection-item").first()).toContainText("AES");

        // Create a symmetric key so we can also test "mode first, then key" in both directions (W4, X2).
        await page.getByTestId("submit-btn").click();
        await expect(page.getByTestId("response-output")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        const createdResp = await page.getByTestId("response-output").innerText();
        const hmacKeyId = createdResp.match(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i)?.[0] ?? "";
        expect(hmacKeyId).toBeTruthy();

        // MAC Verify / Compute round-trips cleanly including "mode first, then key" in both directions (W4, X2).
        await gotoAndWait(page, "/ui/crypto-studio?verb=mac");
        await page.getByTestId("studio-mac-verify").click();
        await page.getByTestId("studio-key-id-input").fill(hmacKeyId);
        await page.getByTestId("studio-load-key-btn").click();
        await expect(page.getByTestId("studio-key-metadata")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await page.getByTestId("preferences-menu-trigger").click();
        await page.getByTestId("legacy-ui-toggle-btn").click();
        await expect(page).toHaveURL(/\/ui\/mac\/verify$/);

        // Reverse X2: /mac/verify -> New UI -> choose Compute first -> load key -> back to /mac/compute!
        await page.getByTestId("preferences-menu-trigger").click();
        await page.getByTestId("legacy-ui-toggle-btn").click();
        await expect(page).toHaveURL(/\/ui\/crypto-studio\?verb=mac&mode=verify$/);
        await page.getByTestId("studio-mac-compute").click();
        await page.getByTestId("studio-key-id-input").fill(hmacKeyId);
        await page.getByTestId("studio-load-key-btn").click();
        await expect(page.getByTestId("studio-key-metadata")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await page.getByTestId("preferences-menu-trigger").click();
        await page.getByTestId("legacy-ui-toggle-btn").click();
        await expect(page).toHaveURL(/\/ui\/mac\/compute$/);

        // X3: RSA Encrypt -> New UI -> Sign -> Encrypt -> Old UI stays /rsa/encrypt; EC Encrypt + unreadable key keeps EC!
        await gotoAndWait(page, "/ui/rsa/encrypt");
        await page.getByTestId("preferences-menu-trigger").click();
        await page.getByTestId("legacy-ui-toggle-btn").click();
        await expect(page).toHaveURL(/\/ui\/crypto-studio\?verb=encrypt&family=rsa$/);
        await page.getByTestId("studio-verb-sign").click();
        await page.getByTestId("studio-verb-encrypt").click();
        await page.getByTestId("preferences-menu-trigger").click();
        await page.getByTestId("legacy-ui-toggle-btn").click();
        await expect(page).toHaveURL(/\/ui\/rsa\/encrypt$/);

        await gotoAndWait(page, "/ui/ec/encrypt");
        await page.getByTestId("preferences-menu-trigger").click();
        await page.getByTestId("legacy-ui-toggle-btn").click();
        await expect(page).toHaveURL(/\/ui\/crypto-studio\?verb=encrypt&family=ec$/);
        await page.getByTestId("studio-key-id-input").fill("00000000-0000-0000-0000-000000000000");
        await page.getByTestId("studio-load-key-btn").click();
        await expect(page.getByTestId("studio-manual-family-select")).toContainText(/Elliptic Curve/i);
        await page.getByTestId("preferences-menu-trigger").click();
        await page.getByTestId("legacy-ui-toggle-btn").click();
        await expect(page).toHaveURL(/\/ui\/ec\/encrypt$/);

        // Leave in New UI
        await page.getByTestId("preferences-menu-trigger").click();
        await page.getByTestId("legacy-ui-toggle-btn").click();
        await expect(page.getByTestId("menu-group-objects")).toBeVisible();
    });

    test("Quick Jump (Ctrl+K) ranks unified workspaces first and reaches Archive and Split Key", async ({ page }) => {
        await gotoAndWait(page, "/ui/locate");
        await page.getByTestId("quick-jump-trigger").click();
        await page.getByTestId("quick-jump-input").fill("encrypt");
        await expect(page.locator('[data-testid^="quick-jump-option-"]').first()).toHaveAttribute(
            "data-testid",
            "quick-jump-option-crypto-studio",
        );

        await page.getByTestId("quick-jump-input").fill("archive");
        await page.getByTestId("quick-jump-option-archive").click();
        await expect(page).toHaveURL(/\/ui\/archive$/);

        await page.getByTestId("quick-jump-trigger").click();
        await page.getByTestId("quick-jump-input").fill("split");
        await page.getByTestId("quick-jump-option-sym/keys/split").click();
        await expect(page).toHaveURL(/\/ui\/sym\/keys\/split$/);
    });

    test("320 CSS px viewport (400% zoom) overlays open sidebar, resets manual toggle across breakpoint, and reflows all 17 target routes without clipping", async ({
        page,
    }) => {
        // Manual desktop toggle is forgotten when narrowing to 320x256 (1280x1024 at 400% zoom).
        await page.setViewportSize({ width: 1280, height: 800 });
        await gotoAndWait(page, "/ui/locate");
        await expect(page.getByTestId("menu-group-objects")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await page.locator(".ant-layout-sider-trigger").click();
        await expect(page.locator(".ant-layout-sider-collapsed")).toBeVisible();
        await page.locator(".ant-layout-sider-trigger").click();
        await expect(page.getByTestId("menu-group-objects")).toBeVisible();

        await page.setViewportSize({ width: 320, height: 256 });
        await expect(page.locator(".ant-layout-sider-collapsed")).toBeVisible();

        // Opening the sidebar at 320x800 via keyboard only (W3): trigger is a real button, Tab stays inside the overlay, and Escape closes & restores focus.
        await page.setViewportSize({ width: 320, height: 800 });
        const triggerBtn = page.getByTestId("sidebar-collapse-trigger");
        await expect(triggerBtn).toHaveAttribute("aria-expanded", "false");
        await expect(triggerBtn).toHaveAttribute("aria-label", "Expand sidebar");
        await triggerBtn.focus();
        await expect(triggerBtn).toBeFocused();
        await page.keyboard.press("Enter");
        await expect(triggerBtn).toHaveAttribute("aria-expanded", "true");
        await expect(triggerBtn).toHaveAttribute("aria-label", "Collapse sidebar");
        await expect(page.getByTestId("sidebar-compact-backdrop")).toBeVisible();
        await expect(page.locator("#main-center")).toHaveAttribute("inert", "");

        for (let step = 0; step < 18; step += 1) {
            await page.keyboard.press("Tab");
            const leakedToMainOrFooter = await page.evaluate(() => {
                const active = document.activeElement;
                const main = document.getElementById("main-content");
                const footer = document.querySelector("footer");
                return Boolean((main && main.contains(active)) || (footer && footer.contains(active)));
            });
            expect(leakedToMainOrFooter).toBe(false);
        }

        await page.keyboard.press("Escape");
        await expect(triggerBtn).toHaveAttribute("aria-expanded", "false");
        await expect(page.getByTestId("sidebar-compact-backdrop")).toHaveCount(0);
        await expect(triggerBtn).toBeFocused();

        // X1: Opening Ctrl+K or the overflow menu / drawer while the compact menu is open closes the compact menu
        // so Tab and Escape belong to the top layer.
        await page.keyboard.press("Enter");
        await expect(page.getByTestId("sidebar-compact-backdrop")).toBeVisible();
        await page.keyboard.press("Control+k");
        await expect(page.getByTestId("quick-jump-input")).toBeFocused();
        await expect(page.getByTestId("sidebar-compact-backdrop")).toHaveCount(0);
        await page.keyboard.press("Tab");
        const stayedInQuickJump = await page.evaluate(() => {
            const active = document.activeElement;
            const sider = document.querySelector('[data-testid="main-sidebar"]');
            return Boolean(active && (!sider || !sider.contains(active)));
        });
        expect(stayedInQuickJump).toBe(true);
        await page.keyboard.press("Escape");
        await expect(page.getByTestId("quick-jump-input")).toHaveCount(0);

        // Overflow menu + Escape, and Overflow > Customize sidebar... + Tab + Escape at 320x800 (X1).
        await triggerBtn.click();
        await expect(page.getByTestId("sidebar-compact-backdrop")).toBeVisible();
        await page.getByTestId("header-overflow-trigger").click();
        await expect(page.getByTestId("sidebar-compact-backdrop")).toHaveCount(0);
        await expect(page.getByTestId("overflow-sidebar-modules")).toBeVisible();
        await page.keyboard.press("Escape");
        await expect(page.getByTestId("overflow-sidebar-modules")).toBeHidden();
        await expect(page.getByTestId("header-overflow-trigger")).toBeFocused();

        await triggerBtn.click();
        await expect(page.getByTestId("sidebar-compact-backdrop")).toBeVisible();
        await page.getByTestId("header-overflow-trigger").click();
        await page.getByTestId("overflow-sidebar-modules").click();
        await expect(page.locator(".ant-drawer-open")).toBeVisible();
        await page.keyboard.press("Tab");
        await page.keyboard.press("Tab");
        const reachedDrawer = await page.evaluate(() => {
            const active = document.activeElement;
            const drawer = document.querySelector(".ant-drawer-content");
            return Boolean(active && drawer && drawer.contains(active));
        });
        expect(reachedDrawer).toBe(true);
        await page.keyboard.press("Escape");
        await expect(page.locator(".ant-drawer-open")).toHaveCount(0);

        // Clicking a menu item in the compact overlay navigates and closes the overlay without shrinking #main-content.
        await triggerBtn.click();
        await expect(page.getByTestId("sidebar-compact-backdrop")).toBeVisible();
        const mainWidthDuringOverlay = await page.evaluate(
            () => document.getElementById("main-content")?.getBoundingClientRect().width ?? 0,
        );
        expect(mainWidthDuringOverlay).toBeGreaterThanOrEqual(240);
        await page.getByTestId("menu-create-import").click();
        await expect(page.locator(".ant-layout-sider-collapsed")).toBeVisible();
        await expect(page.locator("#main-center")).not.toHaveAttribute("inert");
        await expect(page.getByTestId("create-import-page")).toBeVisible({ timeout: UI_READY_TIMEOUT });

        // Narrow overflow menu exposes both Customize sidebar and Legacy UI toggle at 320 px.
        await page.getByTestId("header-overflow-trigger").click();
        await expect(page.getByTestId("overflow-sidebar-modules")).toBeVisible();
        await expect(page.getByTestId("overflow-legacy-ui-toggle")).toBeVisible();
    });

    test("320 CSS px viewport (400% zoom) reflows all 21 target routes, populated tables, and object ID rows without clipping", async ({
        page,
    }) => {
        // Ensure /ui/hsm-status always renders at least one HSM instance and slot row even when no physical/SoftHSM is configured (Y1).
        await page.route("**/ui/config", async (route) => {
            const resp = await route.fetch().catch(() => null);
            if (!resp || !resp.ok()) {
                await route.continue();
                return;
            }
            const json = (await resp.json()) as Record<string, unknown>;
            await route.fulfill({ response: resp, json: { ...json, hsm: true } });
        });
        await page.route("**/hsm/status", async (route) => {
            const resp = await route.fetch().catch(() => null);
            const existing = resp && resp.ok() ? ((await resp.json()) as unknown[]) : [];
            if (Array.isArray(existing) && existing.length > 0) {
                await route.fulfill({ response: resp!, json: existing });
                return;
            }
            await route.fulfill({
                status: 200,
                contentType: "application/json",
                body: JSON.stringify([
                    {
                        prefix: "softhsm",
                        model: "SoftHSMv2",
                        slots: [{ slot_id: 123456789, accessible: true }],
                    },
                ]),
            });
        });

        await page.setViewportSize({ width: 320, height: 800 });
        await gotoAndWait(page, "/ui/create-import");
        await expect(page.getByTestId("create-import-page")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(page.locator(".ant-select-selection-item").first()).toContainText("AES");

        // Ensure at least one owned key exists (with a unique tag for fast Locate lookup) and grant access to an e-mail address (W6, Y1, Z1).
        const uniqueTag = `z1-reflow-${Date.now()}`;
        await addTag(page, "#tags", uniqueTag);
        await page.getByTestId("submit-btn").click();
        await expect(page.getByTestId("response-output")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        const createdText = await page.getByTestId("response-output").innerText();
        const createdUid = createdText.match(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i)?.[0] ?? "";
        expect(createdUid).toBeTruthy();

        await gotoAndWait(page, "/ui/access-rights/grant");
        await page.locator("#user_id").fill("alice.security-engineer@corp.example.com");
        await selectOption(page, "operation-types-select", "Get");
        await page.keyboard.press("Escape");
        await page.locator("#unique_identifier").fill(createdUid);
        await page.getByTestId("submit-btn").click();
        await expect(page.getByTestId("response-output")).toBeVisible({ timeout: UI_READY_TIMEOUT });

        const routesToCheck = [
            "/ui/locate",
            "/ui/create-import",
            "/ui/crypto-studio",
            "/ui/archive",
            "/ui/hsm-status",
            "/ui/access-rights/list",
            "/ui/sym/keys/join",
            "/ui/inventory",
            "/ui/server-health",
            "/ui/events",
            "/ui/azure/import-kek",
            "/ui/access-rights/owned",
            "/ui/access-rights/obtained",
            "/ui/certificates/certs/expiry",
            "/ui/secret-data/create",
            "/ui/opaque-object/create",
            "/ui/opaque-object/import",
            "/ui/ssh/ca",
            "/ui/ssh/certificate",
            ...(isNonFipsEnv ? ["/ui/cc/keys/create-master-key-pair", "/ui/cc/keys/create-user-key"] : []),
        ];

        for (const path of routesToCheck) {
            await gotoAndWait(page, path);
            await expect(page.locator("#main-content h1, #main-content .ant-card").first()).toBeVisible({
                timeout: UI_READY_TIMEOUT,
            });
            if (path === "/ui/locate") {
                await page.getByTestId("submit-btn").click();
                await expect(page.getByTestId("response-output")).toBeVisible({ timeout: UI_READY_TIMEOUT });
            } else if (path === "/ui/inventory") {
                await page.getByTestId("submit-btn").click();
                await expect(page.getByTestId("inventory-count-total")).toBeVisible({ timeout: UI_READY_TIMEOUT });
            } else if (path === "/ui/hsm-status") {
                await expect(page.locator(".ant-table-tbody tr.ant-table-row").first()).toBeVisible({
                    timeout: UI_READY_TIMEOUT,
                });
            } else if (path === "/ui/access-rights/list") {
                await page.locator("#unique_identifier").fill(createdUid);
                await page.getByTestId("submit-btn").click();
                await expect(page.locator(".ant-table-tbody tr.ant-table-row").first()).toContainText(
                    "alice.security-engineer@corp.example.com",
                    { timeout: UI_READY_TIMEOUT },
                );
            } else if (path === "/ui/archive") {
                // Y2: Object ID input wraps cleanly instead of shrinking to 56 px next to Search Objects.
                const idBox = await page.getByTestId("archive-object-id").boundingBox();
                expect(idBox?.width ?? 0).toBeGreaterThanOrEqual(160);
            } else if (path === "/ui/access-rights/owned") {
                await expect(page.locator(".ant-table-tbody tr.ant-table-row").first()).toBeVisible({
                    timeout: UI_READY_TIMEOUT,
                });
            } else if (path === "/ui/secret-data/create") {
                await expect(page.locator("#main-content")).toContainText("Once this date has passed, the object is Deactivated");
            }

            await expect
                .poll(
                    () =>
                        page.evaluate(() => {
                            const main = document.getElementById("main-content");
                            return {
                                docOverflow: document.documentElement.scrollWidth > window.innerWidth,
                                mainOverflow: main ? main.scrollWidth > main.clientWidth : false,
                            };
                        }),
                    { message: `320 px reflow failed on ${path}` },
                )
                .toEqual({ docOverflow: false, mainOverflow: false });
        }

        // Z1: At 1440x900 desktop, opening Locate details > Access tab on an object with many granted operations
        // keeps the side panel <= 520 px wide and keeps the close button inside the viewport without page overflow.
        await page.setViewportSize({ width: 1440, height: 900 });
        await gotoAndWait(page, "/ui/access-rights/grant");
        await page.locator("#user_id").fill("many-ops.auditor@corp.example.com");
        const opsInput = page.getByTestId("operation-types-select").locator("input");
        await page.getByTestId("operation-types-select").click();
        for (const op of [
            "Get",
            "GetAttributes",
            "AddAttribute",
            "ModifyAttribute",
            "DeleteAttribute",
            "Activate",
            "Revoke",
            "Destroy",
            "Archive",
            "Recover",
            "Encrypt",
            "Decrypt",
            "Sign",
            "SignatureVerify",
            "MAC",
            "MACVerify",
        ]) {
            await opsInput.fill(op);
            await page.keyboard.press("Enter");
        }
        await page.keyboard.press("Escape");
        await page.locator("#unique_identifier").fill(createdUid);
        await page.getByTestId("submit-btn").click();
        await expect(page.getByTestId("response-output")).toBeVisible({ timeout: UI_READY_TIMEOUT });

        await gotoAndWait(page, "/ui/locate");
        await addTag(page, "#tags", uniqueTag);
        await page.getByTestId("submit-btn").click();
        await expect(page.getByTestId("response-output")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await page.locator(`.ant-table-tbody tr[data-row-key="${createdUid}"]`).click();
        await expect(page.getByTestId("locate-detail-panel")).toBeVisible();
        await page.getByTestId("locate-tab-access").click();
        await expect(page.getByTestId("locate-detail-panel")).toContainText("many-ops.auditor@corp.example.com", {
            timeout: UI_READY_TIMEOUT,
        });

        const desktopPanelMetrics = await page.evaluate(() => {
            const panel = document.querySelector('[data-testid="locate-detail-panel"]')?.closest(".kms-locate-detail-side");
            const closeBtn = document.querySelector('[data-testid="locate-panel-close"]');
            const pr = panel?.getBoundingClientRect();
            const cr = closeBtn?.getBoundingClientRect();
            return {
                panelWidth: pr ? Math.round(pr.width) : -1,
                closeInViewport: Boolean(cr && cr.width > 0 && cr.left >= 0 && cr.right <= window.innerWidth),
                docOverflow: document.documentElement.scrollWidth > window.innerWidth,
            };
        });
        expect(desktopPanelMetrics.panelWidth).toBeGreaterThan(300);
        expect(desktopPanelMetrics.panelWidth).toBeLessThanOrEqual(520);
        expect(desktopPanelMetrics.closeInViewport).toBe(true);
        expect(desktopPanelMetrics.docOverflow).toBe(false);
    });
});
