/**
 * Certificate expiry page E2E tests (`/ui/certificates/certs/expiry`, `GET /certificates`).
 *
 * Needs no events configuration: the discovery lists the certificates the caller can see.
 * Covers: the page renders, and a search over the longest window returns a result page
 * without error.
 */
import { expect, test } from "@playwright/test";
import { UI_READY_TIMEOUT, gotoAndWait } from "./helpers";

const tid = (id: string) => `[data-testid="${id}"]`;

test.describe("Certificate expiry", () => {
    test("lists the certificates expiring within a window", async ({ page }) => {
        await gotoAndWait(page, "/ui/certificates/certs/expiry");
        await expect(page.locator(tid("submit-btn"))).toBeVisible({ timeout: UI_READY_TIMEOUT });

        await page.locator(tid("expiry-days")).fill("3650");
        await page.locator(tid("submit-btn")).click();

        await expect(page.getByText(/Certificates \(\d+\)/)).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(page.locator(tid("expiry-table"))).toBeVisible();
        await expect(page.locator(tid("response-output"))).toHaveCount(0);
    });
});
