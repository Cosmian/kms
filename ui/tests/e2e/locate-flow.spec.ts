/**
 * Locate flow E2E tests.
 *
 * Covers:
 *   • navigate to the Locate page and confirm the heading renders
 *   • submit an empty search (no filters) and verify a response appears
 *   • "Load more": a full batch of 1000 identifiers without a server total offers the next batch
 *     (Locate responses mocked; other KMIP requests reach the real server)
 */
import { randomUUID } from "node:crypto";

import { expect, test, type Page } from "@playwright/test";
import { UI_READY_TIMEOUT, addTag, extractCount, gotoAndWait, submitAndWaitForResponse } from "./helpers";

const ids = (count: number): string[] => Array.from({ length: count }, () => randomUUID());

/**
 * Answer every Locate request with `batches[OffsetItems]` (no `LocatedItems`), and record the
 * requested offsets; every other KMIP request goes to the server.
 */
async function mockLocateBatches(page: Page, batches: Record<number, string[]>): Promise<number[]> {
    const offsets: number[] = [];
    await page.route("**/kmip/2_1", async (route) => {
        const body = route.request().postData() ?? "";
        if (!body.includes('"tag":"Locate"')) return route.continue();
        expect(body).toMatch(/"tag":"MaximumItems","type":"Integer","value":1000\b/);
        const offset = Number(/"tag":"OffsetItems","type":"Integer","value":(\d+)/.exec(body)?.[1] ?? 0);
        offsets.push(offset);
        await route.fulfill({
            contentType: "application/json",
            body: JSON.stringify({
                tag: "LocateResponse",
                type: "Structure",
                value: (batches[offset] ?? []).map((id) => ({ tag: "UniqueIdentifier", type: "TextString", value: id })),
            }),
        });
    });
    return offsets;
}

test.describe("Locate objects", () => {
    test("navigate to locate page", async ({ page }) => {
        await gotoAndWait(page, "/ui/locate");
        await expect(page.locator('[data-testid="submit-btn"]')).toBeVisible({ timeout: UI_READY_TIMEOUT });
    });

    test("submit locate with no filters returns a response", async ({ page }) => {
        await gotoAndWait(page, "/ui/locate");
        await expect(page.locator('[data-testid="submit-btn"]')).toBeVisible({ timeout: UI_READY_TIMEOUT });

        // Submit with no filters – the server will return all accessible objects
        // or an empty result; either way the response panel should appear.
        const text = await submitAndWaitForResponse(page);
        // Any non-empty response is acceptable ("0 Object(s) located.", list of UUIDs, etc.)
        expect(text.length).toBeGreaterThan(0);
    });
});

test.describe("Locate – load more", () => {
    for (const { name, second, expected } of [
        { name: "appends the next batch", second: ids(3), expected: 1003 },
        // objects created between two batches shift the offsets: a repeated identifier is listed once
        { name: "skips identifiers already listed", second: undefined, expected: 1002 },
    ]) {
        test(name, async ({ page }) => {
            const first = ids(1000);
            const offsets = await mockLocateBatches(page, { 0: first, 1000: second ?? [first[0], ...ids(2)] });
            await gotoAndWait(page, "/ui/locate");
            await expect(page.locator('[data-testid="submit-btn"]')).toBeVisible({ timeout: UI_READY_TIMEOUT });

            expect(extractCount(await submitAndWaitForResponse(page))).toBe(1000);
            await expect(page.locator('[data-testid="locate-more-may-match"]')).toContainText(/more objects may match/i);
            await page.locator('[data-testid="locate-load-more"]').click();

            await expect(page.locator('[data-testid="response-output"]')).toContainText(new RegExp(`${expected} objects located`, "i"));
            // a short batch is the last one
            await expect(page.locator('[data-testid="locate-load-more"]')).toHaveCount(0);
            expect(offsets).toEqual([0, 1000]);
        });
    }

    test("a short batch offers no load more", async ({ page }) => {
        await mockLocateBatches(page, { 0: ids(999) });
        await gotoAndWait(page, "/ui/locate");
        await expect(page.locator('[data-testid="submit-btn"]')).toBeVisible({ timeout: UI_READY_TIMEOUT });

        expect(extractCount(await submitAndWaitForResponse(page))).toBe(999);
        await expect(page.locator('[data-testid="locate-load-more"]')).toHaveCount(0);
    });

    test("a real search with few matches offers no load more", async ({ page }) => {
        await gotoAndWait(page, "/ui/locate");
        await expect(page.locator('[data-testid="submit-btn"]')).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await addTag(page, "#tags", `load-more-${randomUUID()}`);

        expect(await submitAndWaitForResponse(page)).toMatch(/objects?\s+located/i);
        await expect(page.locator('[data-testid="locate-load-more"]')).toHaveCount(0);
        await expect(page.locator('[data-testid="locate-more-may-match"]')).toHaveCount(0);
    });
});
