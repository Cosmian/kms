/**
 * FIPS-mode UI gating E2E tests.
 *
 * Features that do not exist in a FIPS build (OpenPGP, FPE, Anonymize, Covercrypt)
 * must neither appear in the sidebar nor be reachable by typing their URL. MAC (HMAC) is
 * available in FIPS mode and must stay reachable.
 *
 * The server reports its mode through `/server-info`; the response is overridden here
 * so the same assertions run against any server variant.
 */
import { expect, test, type Page } from "@playwright/test";
import { UI_READY_TIMEOUT, gotoAndWait } from "./helpers";

/** Top-level sidebar keys that are not available in FIPS mode. */
const NON_FIPS_MENUS = ["pgp", "fpe", "tokenize", "cc"];

async function forceFipsMode(page: Page, fipsMode: boolean): Promise<void> {
    await page.route("**/server-info", async (route) => {
        const response = await route.fetch();
        const info = (await response.json()) as Record<string, unknown>;
        await route.fulfill({ response, json: { ...info, fips_mode: fipsMode } });
    });
}

const topMenu = (page: Page, key: string) => page.locator(`[data-menu-id$="-${key}"]`);

test.describe("FIPS mode UI gating", () => {
    test("non-FIPS menus are hidden in the sidebar and sidebar modules drawer when the server is in FIPS mode", async ({ page }) => {
        await forceFipsMode(page, true);
        await gotoAndWait(page, "/ui/locate");
        // Wait for the semantic menu to render before asserting absences.
        await expect(topMenu(page, "create-import")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        for (const key of NON_FIPS_MENUS) {
            await expect(topMenu(page, key), `menu "${key}" must be hidden in FIPS mode`).toHaveCount(0);
        }

        // Non-FIPS optional modules must also be absent from Customize sidebar.
        await page.getByTestId("preferences-menu-trigger").click();
        await page.getByTestId("preferences-sidebar-modules-btn").click();
        await expect(page.getByTestId("sidebar-modules-drawer")).toBeVisible();
        await expect(page.getByTestId("sidebar-module-row-cc")).toHaveCount(0);
        await expect(page.getByTestId("sidebar-module-row-tokenize")).toHaveCount(0);
        await page.keyboard.press("Escape");

        // Switching to Legacy UI in FIPS mode keeps non-FIPS menus hidden too.
        await page.getByTestId("preferences-menu-trigger").click();
        await page.getByTestId("legacy-ui-toggle-btn").click();
        await expect(topMenu(page, "sym")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        for (const key of NON_FIPS_MENUS) {
            await expect(topMenu(page, key), `legacy menu "${key}" must be hidden in FIPS mode`).toHaveCount(0);
        }
    });

    test("non-FIPS pages are not reachable by URL when the server is in FIPS mode", async ({ page }) => {
        await forceFipsMode(page, true);
        for (const path of ["pgp/encrypt", "pgp/keys/create", "fpe/encrypt", "tokenize/hash"]) {
            await gotoAndWait(page, `/ui/${path}`);
            await expect(page).toHaveURL(/\/ui\/locate$/, { timeout: UI_READY_TIMEOUT });
        }
    });

    test("PQC pages available in FIPS mode", async ({ page }) => {
        await forceFipsMode(page, true);
        await gotoAndWait(page, "/ui/create-import");
        await expect(page.getByTestId("create-family-pqc")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(page.getByTestId("create-family-pgp")).toHaveCount(0);
        await expect(page.getByTestId("create-family-fpe")).toHaveCount(0);
        await gotoAndWait(page, "/ui/pqc/keys/create");
        await expect(page).toHaveURL(/\/ui\/pqc\/keys\/create$/);
    });

    test("MAC pages stay available when the server is in FIPS mode", async ({ page }) => {
        await forceFipsMode(page, true);
        await gotoAndWait(page, "/ui/crypto-studio");
        await expect(page.getByTestId("studio-verb-mac")).toBeVisible({ timeout: UI_READY_TIMEOUT });

        // MAC optional module can also be turned on in the semantic sidebar in FIPS mode.
        await page.getByTestId("preferences-menu-trigger").click();
        await page.getByTestId("preferences-sidebar-modules-btn").click();
        await page.getByTestId("toggle-module-mac").click();
        await page.keyboard.press("Escape");
        await expect(topMenu(page, "mac")).toBeVisible({ timeout: UI_READY_TIMEOUT });

        await gotoAndWait(page, "/ui/mac/compute");
        await expect(page).toHaveURL(/\/ui\/mac\/compute$/);
        await expect(page.locator('textarea[placeholder="e.g. 0011223344556677"]')).toBeVisible({ timeout: UI_READY_TIMEOUT });
    });

    test("Covercrypt and OpenPGP are shown when the server is not in FIPS mode", async ({ page }) => {
        await forceFipsMode(page, false);
        await gotoAndWait(page, "/ui/locate");
        await expect(topMenu(page, "cc")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await gotoAndWait(page, "/ui/create-import");
        await expect(page.getByTestId("create-family-pgp")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await gotoAndWait(page, "/ui/pgp/encrypt");
        await expect(page).toHaveURL(/\/ui\/pgp\/encrypt$/);
        await expect(page.locator('[data-testid="submit-btn"]')).toBeVisible({ timeout: UI_READY_TIMEOUT });
    });
});
