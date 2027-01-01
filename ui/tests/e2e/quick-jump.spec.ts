/**
 * Quick jump (Ctrl+K) and responsive header E2E tests.
 *
 * The dialog indexes the sidebar menu, so FIPS gating and routing are checked here against the
 * real application; keyboard handling details (IME, wrap-around, Create access) are covered by the
 * unit tests.
 */
import { expect, test, type Page } from "@playwright/test";
import { UI_READY_TIMEOUT, gotoAndWait } from "./helpers";

const trigger = (page: Page) => page.getByTestId("quick-jump-trigger");
const input = (page: Page) => page.getByTestId("quick-jump-input");

async function forceFipsMode(page: Page, fipsMode: boolean): Promise<void> {
    await page.route("**/server-info", async (route) => {
        const response = await route.fetch();
        const info = (await response.json()) as Record<string, unknown>;
        await route.fulfill({ response, json: { ...info, fips_mode: fipsMode } });
    });
}

async function openFromKeyboard(page: Page): Promise<void> {
    // The trigger is rendered once the layout is ready, so it also marks the shortcut listener as installed.
    await expect(trigger(page)).toBeVisible({ timeout: UI_READY_TIMEOUT });
    await page.keyboard.press("Control+k");
    await expect(input(page)).toBeFocused();
}

test.describe("Quick jump dialog", () => {
    test.beforeEach(async ({ page }) => {
        await gotoAndWait(page, "/ui/locate");
    });

    test("Ctrl+K opens the dialog with the search field focused and Ctrl+K closes it again", async ({ page }) => {
        await openFromKeyboard(page);
        await expect(page.getByRole("dialog")).toBeVisible();
        await page.keyboard.press("Control+k");
        await expect(input(page)).toBeHidden();
    });

    test("the search field takes the focus at once, so keys typed right after Ctrl+K are kept", async ({ page }) => {
        await expect(trigger(page)).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await page.keyboard.press("Control+k");
        // Focusing only after antd's 0.3 s opening zoom lost the first keys typed.
        await expect(input(page)).toBeFocused({ timeout: 250 });
    });

    test("reopening during the closing animation still focuses the search field", async ({ page }) => {
        await openFromKeyboard(page);
        // A click on the backdrop closes the dialog; Ctrl+K reopens it before it is gone.
        await page.mouse.click(10, 10);
        await page.keyboard.press("Control+k");
        await expect(input(page)).toBeFocused();
    });

    test("the typed text is highlighted where it matched", async ({ page }) => {
        await openFromKeyboard(page);
        await input(page).fill("AWS");
        await expect(page.getByTestId("quick-jump-option-aws/import-kek").getByTestId("quick-jump-match")).toHaveText("AWS");
    });

    test("typing a tool name and pressing Enter opens that page", async ({ page }) => {
        await openFromKeyboard(page);
        await input(page).fill("csr");
        await expect(page.getByTestId("quick-jump-option-certificates/certs/generate-csr")).toBeVisible();
        await page.keyboard.press("Enter");
        await expect(page).toHaveURL(/\/ui\/certificates\/certs\/generate-csr$/);
        await expect(input(page)).toBeHidden();
    });

    test("an algorithm name finds the page through its alias and a click opens it", async ({ page }) => {
        await expect(trigger(page)).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await trigger(page).click();
        await input(page).fill("ml-kem");
        await page.getByTestId("quick-jump-option-pqc/encapsulate").click();
        await expect(page).toHaveURL(/\/ui\/pqc\/encapsulate$/);
    });

    test("arrow keys move the selection before Enter opens it", async ({ page }) => {
        await openFromKeyboard(page);
        await input(page).fill("rekey");
        const options = page.getByRole("option");
        await expect(options.first()).toHaveAttribute("aria-selected", "true");
        await page.keyboard.press("ArrowDown");
        await expect(options.nth(1)).toHaveAttribute("aria-selected", "true");
        const target = (await options.nth(1).getAttribute("data-testid"))?.replace("quick-jump-option-", "");
        expect(target).toBeTruthy();
        await page.keyboard.press("Enter");
        await expect(page).toHaveURL(new RegExp(`/ui/${target}$`));
    });

    test("Escape closes the dialog without navigating", async ({ page }) => {
        await openFromKeyboard(page);
        await input(page).fill("csr");
        await page.keyboard.press("Escape");
        await expect(input(page)).toBeHidden();
        await expect(page).toHaveURL(/\/ui\/locate$/);
    });

    test("Escape pressed before the dialog takes the focus still closes it", async ({ page }) => {
        await expect(trigger(page)).toBeVisible({ timeout: UI_READY_TIMEOUT });
        // Click and Escape in one task: the key lands on the trigger, before the dialog has moved the focus.
        await trigger(page).evaluate(async (button) => {
            button.focus();
            button.click();
            button.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
            // Two frames: React renders the click and the key, and antd mounts the dialog if it is still open.
            await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
        });
        await expect(input(page)).toBeHidden();
        await expect(trigger(page)).toBeFocused();
    });

    test("a query that matches nothing shows the empty state and Enter does nothing", async ({ page }) => {
        await openFromKeyboard(page);
        await input(page).fill("zzzz-no-such-page");
        await expect(page.getByTestId("quick-jump-empty")).toBeVisible();
        await page.keyboard.press("Enter");
        await expect(input(page)).toBeVisible();
        await expect(page).toHaveURL(/\/ui\/locate$/);
    });

    test("letter case and extra spaces do not matter", async ({ page }) => {
        await openFromKeyboard(page);
        await input(page).fill("GENERATE   CSR");
        await expect(page.getByTestId("quick-jump-option-certificates/certs/generate-csr")).toBeVisible();
    });
});

test.describe("Quick jump follows the server mode", () => {
    test("pages missing from a FIPS build are not offered", async ({ page }) => {
        await forceFipsMode(page, true);
        await gotoAndWait(page, "/ui/locate");
        await openFromKeyboard(page);
        await input(page).fill("openpgp");
        await expect(page.getByTestId("quick-jump-empty")).toBeVisible();
        await input(page).fill("ml-kem");
        await expect(page.getByTestId("quick-jump-option-pqc/encapsulate")).toBeVisible();
    });

    test("OpenPGP pages are offered when the server is not in FIPS mode", async ({ page }) => {
        await forceFipsMode(page, false);
        await gotoAndWait(page, "/ui/locate");
        await openFromKeyboard(page);
        await input(page).fill("openpgp");
        await expect(page.getByTestId("quick-jump-option-pgp/encrypt")).toBeVisible();
    });
});

test.describe("Responsive header", () => {
    test("laptop width shows the compact KMS title and the search field with its shortcut hint", async ({ page }) => {
        await page.setViewportSize({ width: 1440, height: 900 });
        await gotoAndWait(page, "/ui/locate");
        await expect(page.getByTestId("header-title-short")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(page.getByTestId("header-title-full")).toBeHidden();
        await expect(page.getByTestId("quick-jump-label")).toBeVisible();
        await expect(page.getByTestId("quick-jump-shortcut")).toBeVisible();
    });

    test("very wide screens show the full product name", async ({ page }) => {
        await page.setViewportSize({ width: 2200, height: 1000 });
        await gotoAndWait(page, "/ui/locate");
        await expect(page.getByTestId("header-title-full")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(page.getByTestId("header-title-short")).toBeHidden();
    });

    test("a small window keeps the quick jump reachable as an icon button", async ({ page }) => {
        await page.setViewportSize({ width: 900, height: 700 });
        await gotoAndWait(page, "/ui/locate");
        await expect(trigger(page)).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(page.getByTestId("quick-jump-label")).toBeHidden();
        await expect(page.getByTestId("quick-jump-shortcut")).toBeHidden();
        await trigger(page).click();
        await expect(input(page)).toBeFocused();
        // The header must not overflow horizontally.
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        expect(overflow).toBeLessThanOrEqual(0);
    });
});
