/**
 * HSM configuration reload from the HSM Status page (`POST /hsm/reload`, issue #1794).
 *
 * `/ui/config` is mocked to show the page and the button (HSM configured, caller Crypto Officer);
 * `/hsm/reload` is mocked to reach the answers the e2e server cannot produce on demand (instances
 * added, a refused reload). The server-side reload itself is covered by the Rust tests.
 */
import { expect, test, type Page, type Route } from "@playwright/test";
import { UI_READY_TIMEOUT, gotoAndWait } from "./helpers";

function corsHeaders(route: Route): Record<string, string> {
    const origin = route.request().headers().origin;
    return origin
        ? {
              "access-control-allow-origin": origin,
              "access-control-allow-credentials": "true",
              "access-control-allow-headers": "content-type",
              "access-control-allow-methods": "POST, GET, OPTIONS",
          }
        : {};
}

async function mockUiConfig(page: Page, cryptoOfficer: boolean): Promise<void> {
    await page.route("**/ui/config", (route) =>
        route.fulfill({
            headers: corsHeaders(route),
            json: { kv: false, hsm: true, google_cse: false, crypto_officer: cryptoOfficer },
        }),
    );
}

async function mockReload(page: Page, status: number, body: unknown): Promise<void> {
    await page.route("**/hsm/reload", (route) => {
        const headers = corsHeaders(route);
        if (route.request().method() === "OPTIONS") return route.fulfill({ status: 204, headers });
        return typeof body === "string"
            ? route.fulfill({ status, headers, contentType: "text/plain", body })
            : route.fulfill({ status, headers, json: body });
    });
}

test.describe("HSM configuration reload", () => {
    test("a Crypto Officer reloads and sees what changed", async ({ page }) => {
        await mockUiConfig(page, true);
        await mockReload(page, 200, {
            added: ["hsm::softhsm2"],
            removed: [],
            changed: [{ prefix: "hsm", slots_added: [2], slots_removed: [], pin_changed_slots: [], admins_changed: false }],
        });
        await gotoAndWait(page, "/ui/hsm-status");
        await page.getByTestId("hsm-reload-btn").click();
        await expect(page.getByTestId("hsm-reload-result")).toHaveText(
            "HSM configuration reloaded. Added: hsm::softhsm2. Removed: -. Changed: hsm.",
            { timeout: UI_READY_TIMEOUT },
        );
    });

    test("an unchanged configuration is reported as such", async ({ page }) => {
        await mockUiConfig(page, true);
        await mockReload(page, 200, { added: [], removed: [], changed: [] });
        await gotoAndWait(page, "/ui/hsm-status");
        await page.getByTestId("hsm-reload-btn").click();
        await expect(page.getByTestId("hsm-reload-result")).toHaveText("The HSM configuration is unchanged.", {
            timeout: UI_READY_TIMEOUT,
        });
    });

    test("a refused reload shows the server reason as plain text", async ({ page }) => {
        await mockUiConfig(page, true);
        await mockReload(page, 422, "HSM instance 'hsm': slot 1: Failed logging in <img src=x onerror=alert(1)>");
        await gotoAndWait(page, "/ui/hsm-status");
        await page.getByTestId("hsm-reload-btn").click();
        const result = page.getByTestId("hsm-reload-result");
        await expect(result).toContainText("The HSM configuration was not reloaded", { timeout: UI_READY_TIMEOUT });
        await expect(result).toContainText("slot 1: Failed logging in");
        await expect(result.locator("img")).toHaveCount(0);
    });

    test("users who are not Crypto Officers get no reload button", async ({ page }) => {
        await mockUiConfig(page, false);
        await gotoAndWait(page, "/ui/hsm-status");
        await expect(page.getByTestId("submit-btn")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(page.getByTestId("hsm-reload-btn")).toHaveCount(0);
    });
});
