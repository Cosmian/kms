/**
 * Key lifecycle event notifications — Events page E2E tests.
 *
 * The page is reserved to Crypto Officers and needs `[events] enabled = true`, so these tests
 * need a dedicated server (the default `test_ui.sh` server has neither) and are skipped unless
 * `PLAYWRIGHT_EVENTS_SERVER=true`. Without it, only the standard-server test runs (the refusal is shown):
 *
 * ```bash
 * cargo run -p cosmian_kms_server --features non-fips -- -c test_configs/server/rbac/events.toml
 *
 * cd ui && CI=true PLAYWRIGHT_BASE_URL=https://127.0.0.1:10005 PLAYWRIGHT_KMS_URL=https://127.0.0.1:10005 \
 *   PLAYWRIGHT_EVENTS_SERVER=true pnpm run test:e2e tests/e2e/events-subscriptions.spec.ts
 * ```
 *
 * `owner.client@acme.com` (the client certificate Playwright presents) is the Crypto Officer; the server serves the built UI (`pnpm -C ui build:vite`).
 *
 * Covers: subscribe (the signing secret is shown once), list, delete, and the refusal of an
 * unsafe webhook URL.
 */
import { expect, test } from "@playwright/test";
import { UI_READY_TIMEOUT, gotoAndWait, selectMultipleOptions } from "./helpers";

const EVENTS_SERVER = process.env.PLAYWRIGHT_EVENTS_SERVER === "true";

const tid = (id: string) => `[data-testid="${id}"]`;

/** Unique per call: tests are retried and share one server. */
const uniq = () => `e2e-events-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;

test.describe("Events page on the standard server", () => {
    test.skip(EVENTS_SERVER, "Runs against the default test_ui.sh server, which has events disabled");

    test("the server's refusal is shown and nothing is listed", async ({ page }) => {
        await gotoAndWait(page, "/ui/events");
        await expect(page.locator(tid("response-output"))).toContainText("event notifications are not enabled", {
            timeout: UI_READY_TIMEOUT,
        });
        await expect(page.locator(`${tid("events-subscriptions")} .ant-table-row`)).toHaveCount(0);
    });
});

test.describe("Events page", () => {
    test.skip(!EVENTS_SERVER, "Requires a server with events enabled and a Crypto Officer (PLAYWRIGHT_EVENTS_SERVER=true)");

    test("subscribe, list and delete a webhook subscription", async ({ page }) => {
        const url = `https://events.example.com/${uniq()}`;
        await gotoAndWait(page, "/ui/events");
        await expect(page.locator(tid("events-url"))).toBeVisible({ timeout: UI_READY_TIMEOUT });

        await page.locator(tid("events-url")).fill(url);
        await selectMultipleOptions(page, "#event_types", ["revoked"]);
        await page.locator(tid("events-submit")).click();

        // The signing secret (64 hex characters) is shown once, in the response panel.
        await expect(page.locator(tid("response-output"))).toHaveText(
            /Subscription [0-9a-f-]{36} created\. Signing secret .*: [0-9a-f]{64}/,
        );
        const row = page.locator(tid("events-subscriptions")).locator("tr", { hasText: url });
        await expect(row).toBeVisible();
        await expect(row).toContainText("revoked");

        await row.locator(tid("events-delete")).click();
        await page.getByRole("button", { name: "OK" }).click();
        await expect(row).toHaveCount(0);
    });

    test("refuses a webhook that targets a private address", async ({ page }) => {
        await gotoAndWait(page, "/ui/events");
        await expect(page.locator(tid("events-url"))).toBeVisible({ timeout: UI_READY_TIMEOUT });

        await page.locator(tid("events-url")).fill("https://169.254.169.254/latest");
        await page.locator(tid("events-submit")).click();

        await expect(page.locator(tid("response-output"))).toHaveText(/private, loopback, link-local or internal/);
        await expect(page.locator(tid("events-subscriptions")).locator("tr", { hasText: "169.254.169.254" })).toHaveCount(0);
    });
});
