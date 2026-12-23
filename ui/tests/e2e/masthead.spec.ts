/**
 * PatternFly-style masthead and footer HSM status E2E tests.
 */
import { expect, test } from "@playwright/test";
import { UI_READY_TIMEOUT, gotoAndWait } from "./helpers";

const LAPTOP_VIEWPORTS = [
    { name: "1280x720", width: 1280, height: 720 },
    { name: "1366x768", width: 1366, height: 768 },
    { name: "1440x900", width: 1440, height: 900 },
    { name: "1536x864", width: 1536, height: 864 },
    { name: "1920x1080", width: 1920, height: 1080 },
    { name: "2560x1440", width: 2560, height: 1440 },
] as const;

test.describe("Masthead utilities, user menu and footer HSM", () => {
    test("brand logo navigates back to /ui/locate", async ({ page }) => {
        await gotoAndWait(page, "/ui/server-health");
        await page.getByTestId("header-home-link").click();
        await expect(page).toHaveURL(/\/ui\/locate$/);
    });

    test("Download CLI icon button exposes the external link", async ({ page }) => {
        await gotoAndWait(page, "/ui/locate");
        const btn = page.getByTestId("download-cli-btn");
        await expect(btn).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(btn).toHaveAttribute("target", "_blank");
        await expect(btn).toHaveAttribute("rel", "noopener noreferrer");
    });

    test("Preferences popover toggles theme and switches language", async ({ page }) => {
        await gotoAndWait(page, "/ui/locate");
        await page.getByTestId("preferences-menu-trigger").click();
        await expect(page.getByTestId("preferences-popover")).toBeVisible();

        await page.getByTestId("theme-segmented").getByText("Dark").click();
        await expect(page.locator("html")).toHaveClass(/\bdark\b/);

        await page.getByTestId("language-switcher").click();
        await page.locator(".ant-select-item-option", { hasText: "Français" }).click();
        await expect(page.locator("html")).toHaveAttribute("lang", "fr");
    });

    test("Help dropdown lists docs, API docs and opens Quick jump", async ({ page }) => {
        await gotoAndWait(page, "/ui/locate");
        await page.getByTestId("help-menu-trigger").click();
        await expect(page.getByTestId("help-docs-link")).toBeVisible();
        await expect(page.getByTestId("help-api-docs-link")).toHaveAttribute("href", "/swagger");

        await page.getByTestId("help-quick-jump").click();
        await expect(page.getByTestId("quick-jump-input")).toBeFocused({ timeout: 500 });
    });

    test("User menu shows identity and auth method", async ({ page }) => {
        await gotoAndWait(page, "/ui/locate");
        await page.getByTestId("user-menu-trigger").click();
        await expect(page.getByTestId("user-menu-identity")).toBeVisible();
        await expect(page.getByTestId("user-menu-auth-tag")).toBeVisible();
    });

    test("HSM instances render in the footer and link to /ui/hsm-status", async ({ page }) => {
        await page.route("**/server-info", async (route) => {
            const response = await route.fetch();
            const info = (await response.json()) as Record<string, unknown>;
            await route.fulfill({
                response,
                json: {
                    ...info,
                    hsm_instances: [
                        {
                            prefix: "hsm::proteccio_0",
                            model: "Proteccio",
                            slots: [
                                { slot_id: 0, accessible: true },
                                { slot_id: 1, accessible: true },
                                { slot_id: 2, accessible: true },
                            ],
                        },
                        {
                            prefix: "hsm::softhsm2_1",
                            model: "SoftHSM2",
                            slots: [{ slot_id: 3, accessible: true }],
                        },
                    ],
                },
            });
        });

        await gotoAndWait(page, "/ui/locate");
        const footerHsm = page.getByTestId("footer-hsm");
        await expect(footerHsm).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(footerHsm).toContainText("HSM: 2 (4 slots)");

        await footerHsm.click();
        await expect(page).toHaveURL(/\/ui\/hsm-status$/);
    });

    test("Preferences popover is keyboard-operable (Enter focuses inside, Escape closes and restores focus)", async ({ page }) => {
        await gotoAndWait(page, "/ui/locate");
        const trigger = page.getByTestId("preferences-menu-trigger");
        await trigger.focus();
        await page.keyboard.press("Enter");
        await expect(page.getByTestId("preferences-popover")).toBeVisible();

        await expect
            .poll(() =>
                page.evaluate(() => {
                    const pop = document.querySelector('[data-testid="preferences-popover"]');
                    return !!pop && pop.contains(document.activeElement);
                }),
            )
            .toBe(true);

        await page.keyboard.press("ArrowRight");
        await expect(page.locator("html")).toHaveClass(/\bdark\b/);

        await page.keyboard.press("Escape");
        await expect(page.getByTestId("preferences-popover")).toBeHidden();
        await expect(trigger).toBeFocused();
    });

    test("narrow viewports (640 px and 375 px) keep Quick jump, overflow and User menu onscreen and clickable", async ({ page }) => {
        await page.route("**/me", (route) =>
            route.fulfill({
                status: 200,
                contentType: "application/json",
                body: JSON.stringify({ user: "jean-baptiste.delacroix@eviden.com" }),
            }),
        );

        for (const width of [640, 375]) {
            await page.setViewportSize({ width, height: 800 });
            await gotoAndWait(page, "/ui/locate");
            await expect(page.getByTestId("preferences-menu-trigger")).toBeHidden();

            const search = page.getByTestId("quick-jump-trigger");
            const overflow = page.getByTestId("header-overflow-trigger");
            const user = page.getByTestId("user-menu-trigger");
            await expect(overflow).toBeVisible();
            await expect(user).toBeVisible();

            const searchBox = await search.boundingBox();
            const overflowBox = await overflow.boundingBox();
            const userBox = await user.boundingBox();
            expect(searchBox).not.toBeNull();
            expect(overflowBox).not.toBeNull();
            expect(userBox).not.toBeNull();
            if (searchBox && overflowBox && userBox) {
                expect(searchBox.x + searchBox.width).toBeLessThanOrEqual(overflowBox.x);
                expect(overflowBox.x + overflowBox.width).toBeLessThanOrEqual(userBox.x);
                expect(userBox.x + userBox.width).toBeLessThanOrEqual(width);
            }

            // Clicking each control opens its real target instead of hitting a neighbour.
            await search.click();
            await expect(page.getByTestId("quick-jump-input")).toBeVisible();
            await page.keyboard.press("Escape");
            await expect(page.getByTestId("quick-jump-input")).toBeHidden();

            await user.click();
            await expect(page.getByTestId("user-menu-identity")).toContainText("jean-baptiste.delacroix@eviden.com");
            await page.keyboard.press("Escape");
        }
    });

    for (const vp of LAPTOP_VIEWPORTS) {
        test(`no header overlap or horizontal overflow at ${vp.name}`, async ({ page }) => {
            await page.setViewportSize({ width: vp.width, height: vp.height });
            await gotoAndWait(page, "/ui/locate");
            await expect(page.getByTestId("user-menu-trigger")).toBeVisible({ timeout: UI_READY_TIMEOUT });

            const brand = await page.getByTestId("header-home-link").boundingBox();
            const search = await page.getByTestId("quick-jump-trigger").boundingBox();
            const actions = await page.getByTestId("header-actions").boundingBox();
            expect(brand).not.toBeNull();
            expect(search).not.toBeNull();
            expect(actions).not.toBeNull();

            if (brand && search && actions) {
                expect(brand.x + brand.width).toBeLessThanOrEqual(search.x);
                expect(search.x + search.width).toBeLessThanOrEqual(actions.x);
                expect(actions.x + actions.width).toBeLessThanOrEqual(vp.width);
            }

            const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
            expect(overflow).toBe(false);
        });
    }
});
