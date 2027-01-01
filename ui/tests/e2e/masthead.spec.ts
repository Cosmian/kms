/**
 * PatternFly-style masthead and footer HSM status E2E tests.
 */
import { expect, test, type Page } from "@playwright/test";
import { UI_READY_TIMEOUT, gotoAndWait, selectOption } from "./helpers";

const LAPTOP_VIEWPORTS = [
    { name: "1280x720", width: 1280, height: 720 },
    { name: "1366x768", width: 1366, height: 768 },
    { name: "1440x900", width: 1440, height: 900 },
    { name: "1536x864", width: 1536, height: 864 },
    { name: "1920x1080", width: 1920, height: 1080 },
    { name: "2560x1440", width: 2560, height: 1440 },
] as const;

/** Shipped `blank` theme: a long product name and a 240x56 wordmark. */
const WHITE_LABEL_BRANDING = {
    title: "Your Brand",
    logoAlt: "Your Brand Key Management",
    logoLightUrl: "/ui/themes/blank/logo-light.svg",
    logoDarkUrl: "/ui/themes/blank/logo-dark.svg",
};

/** `shortcutVisible` undefined: the squeezed white-label header may keep or drop the hint, both are valid. */
async function expectHeaderZonesApart(page: Page, viewportWidth: number, shortcutVisible?: boolean) {
    await expect(page.getByTestId("user-menu-trigger")).toBeVisible({ timeout: UI_READY_TIMEOUT });
    const brand = await page.getByTestId("header-home-link").boundingBox();
    const search = await page.getByTestId("quick-jump-trigger").boundingBox();
    const actions = await page.getByTestId("header-actions").boundingBox();
    if (!brand || !search || !actions) throw new Error("header region has no layout box");
    expect(brand.x + brand.width).toBeLessThanOrEqual(search.x);
    expect(search.x + search.width).toBeLessThanOrEqual(actions.x);
    expect(actions.x + actions.width).toBeLessThanOrEqual(viewportWidth);
    const shortcut = page.getByTestId("quick-jump-shortcut");
    if (shortcutVisible === false) await expect(shortcut).toBeHidden();
    if (shortcutVisible === true) await expect(shortcut).toBeVisible();
    if (shortcutVisible ?? (await shortcut.isVisible())) {
        const hint = await shortcut.boundingBox();
        if (!hint) throw new Error("quick jump shortcut has no layout box");
        expect(hint.x + hint.width).toBeLessThanOrEqual(search.x + search.width);
    }

    const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
    expect(overflow).toBe(false);
}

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

        await selectOption(page, "language-switcher", "🇫🇷 Français");
        await expect(page.locator("html")).toHaveAttribute("lang", "fr");
    });

    test("Help dropdown lists docs, API docs and Guided tour (without Quick jump)", async ({ page }) => {
        await gotoAndWait(page, "/ui/locate");
        await page.getByTestId("help-menu-trigger").click();
        await expect(page.getByTestId("help-docs-link")).toBeVisible();
        await expect(page.getByTestId("help-api-docs-link")).toHaveAttribute("href", "/swagger");
        await expect(page.getByTestId("help-quick-jump")).toHaveCount(0);
        await expect(page.getByTestId("help-guided-tour")).toBeVisible();

        await page.getByTestId("help-guided-tour").click();
        await expect(page.getByTestId("tour-step-welcome")).toBeVisible();
        await page.getByTestId("tour-decline-btn").click();
        await expect(page.getByTestId("tour-step-welcome")).toBeHidden();
    });

    test("Guided tour walks all 4 passes and shows a temporary fictitious HSM preview when no HSM is configured", async ({ page }) => {
        await page.route("**/server-info", async (route) => {
            const response = await route.fetch();
            const info = (await response.json()) as Record<string, unknown>;
            await route.fulfill({ response, json: { ...info, hsm_instances: [] } });
        });

        await gotoAndWait(page, "/ui/locate");
        await expect(page.getByTestId("footer-hsm")).toHaveCount(0);
        await expect(page.getByTestId("footer-hsm-preview")).toHaveCount(0);

        await page.getByTestId("help-menu-trigger").click();
        await page.getByTestId("help-guided-tour").click();
        await expect(page.getByTestId("tour-step-welcome")).toBeVisible();

        await page.getByTestId("tour-next-btn").click();
        await expect(page.getByTestId("tour-step-quick-jump")).toBeVisible();

        await page.getByTestId("tour-next-btn").click();
        await expect(page.getByTestId("tour-step-utilities")).toBeVisible();

        await page.getByTestId("tour-next-btn").click();
        await expect(page.getByTestId("tour-step-user-menu")).toBeVisible();

        await page.getByTestId("tour-next-btn").click();
        await expect(page.getByTestId("tour-step-hsm")).toBeVisible();
        await expect(page.getByTestId("footer-hsm-preview")).toBeVisible();

        await page.getByTestId("tour-finish-btn").click();
        await expect(page.getByTestId("tour-step-hsm")).toBeHidden();
        await expect(page.getByTestId("footer-hsm-preview")).toHaveCount(0);
    });

    test("Guided tour highlights the real footer HSM when configured and closes on Escape", async ({ page }) => {
        await page.route("**/server-info", async (route) => {
            const response = await route.fetch();
            const info = (await response.json()) as Record<string, unknown>;
            await route.fulfill({
                response,
                json: {
                    ...info,
                    hsm_instances: [{ prefix: "hsm::softhsm2_1", model: "SoftHSM2", slots: [{ slot_id: 0, accessible: true }] }],
                },
            });
        });

        await gotoAndWait(page, "/ui/locate");
        await expect(page.getByTestId("footer-hsm")).toBeVisible({ timeout: UI_READY_TIMEOUT });

        await page.getByTestId("help-menu-trigger").click();
        await page.getByTestId("help-guided-tour").click();
        await page.getByTestId("tour-next-btn").click(); // quick-jump
        await page.getByTestId("tour-next-btn").click(); // utilities
        await page.getByTestId("tour-next-btn").click(); // user-menu
        await page.getByTestId("tour-next-btn").click(); // hsm

        await expect(page.getByTestId("tour-step-hsm")).toBeVisible();
        await expect(page.getByTestId("footer-hsm-preview")).toHaveCount(0);

        await page.keyboard.press("Escape");
        await expect(page.getByTestId("tour-step-hsm")).toBeHidden();
    });

    test("User menu shows identity, auth method and permissions checklist", async ({ page }) => {
        await page.route("**/access/crypto_officer/status", (route) =>
            route.fulfill({
                status: 200,
                contentType: "application/json",
                body: JSON.stringify({
                    enabled: true,
                    users: ["admin"],
                    active_co_users: ["admin"],
                    custodians_count: 1,
                    require_ceremony: true,
                    ceremony_activated: true,
                    is_crypto_officer: true,
                }),
            }),
        );

        await gotoAndWait(page, "/ui/locate");
        await page.getByTestId("user-menu-trigger").click();
        await expect(page.getByTestId("user-menu-identity")).toBeVisible();
        await expect(page.getByTestId("user-menu-auth-tag")).toBeVisible();
        await expect(page.getByTestId("user-menu-create-perm")).toBeVisible();
        await expect(page.getByTestId("user-menu-co-status")).toContainText("Crypto Officer");
        await expect(page.getByTestId("user-menu-privileged-perm")).toBeVisible();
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

    test("narrow viewports (640 px and 375 px) collapse utilities into the kebab without overlapping controls", async ({ page }) => {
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

            const brand = page.getByTestId("header-home-link");
            const search = page.getByTestId("quick-jump-trigger");
            const overflow = page.getByTestId("header-overflow-trigger");
            const user = page.getByTestId("user-menu-trigger");
            await expect(overflow).toBeVisible();
            await expect(user).toBeVisible();

            const brandBox = await brand.boundingBox();
            const searchBox = await search.boundingBox();
            const overflowBox = await overflow.boundingBox();
            const userBox = await user.boundingBox();
            if (!brandBox || !searchBox || !overflowBox || !userBox) throw new Error("header control has no layout box");
            expect(brandBox.x + brandBox.width).toBeLessThanOrEqual(searchBox.x);
            expect(searchBox.x + searchBox.width).toBeLessThanOrEqual(overflowBox.x);
            expect(overflowBox.x + overflowBox.width).toBeLessThanOrEqual(userBox.x);
            expect(userBox.x + userBox.width).toBeLessThanOrEqual(width);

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
            await expectHeaderZonesApart(page, vp.width, true);
        });
    }

    for (const { width, fontPx } of [{ width: 1024 }, { width: 768 }, { width: 768, fontPx: 12 }]) {
        const font = fontPx ? ` with a ${fontPx} px browser font` : "";
        test(`a white-label long name and wide logo keep the header intact at ${width}px${font}`, async ({ page }) => {
            if (fontPx) {
                // Chrome's "Small" font setting: rem breakpoints start earlier, so `lg` applies at 768 px.
                const cdp = await page.context().newCDPSession(page);
                await cdp.send("Page.setFontSizes", { fontSizes: { standard: fontPx, fixed: fontPx } });
            }
            await page.route("**/ui/branding.json*", (route) => route.fulfill({ json: WHITE_LABEL_BRANDING }));
            await page.route("**/me", (route) => route.fulfill({ json: { user: "jean-baptiste.delacroix@eviden.com" } }));
            await page.setViewportSize({ width, height: 800 });
            await gotoAndWait(page, "/ui/locate");
            const title = page.getByTestId("header-title-short");
            await expect(title).toBeVisible();
            await expect(title).toHaveText(WHITE_LABEL_BRANDING.logoAlt);
            // The fix must shrink the brand, not hide it.
            const logo = page.getByTestId("header-home-link").locator("img");
            await expect(logo).toBeVisible();
            await expect.poll(() => logo.evaluate((img: HTMLImageElement) => img.complete && img.naturalWidth > 0)).toBe(true);
            const logoBox = await logo.boundingBox();
            if (!logoBox) throw new Error("header logo has no layout box");
            expect(logoBox.width).toBeLessThanOrEqual(192);
            // below `lg` the trigger is an icon button with no room for the hint
            await expectHeaderZonesApart(page, width, width === 768 && !fontPx ? false : undefined);
        });
    }
});
