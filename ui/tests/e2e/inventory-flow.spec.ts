/**
 * Cryptographic Inventory page E2E tests.
 *
 * The page shows `GET /v1/inventory/cbom` (a CycloneDX CBOM) with a quantum-vulnerability verdict
 * per asset. The first test runs against the real server; the others mock the endpoint to reach
 * states a plain test server cannot produce (pagination, a verdict mix, a refusal).
 */
import { expect, test, type Page } from "@playwright/test";
import { UI_READY_TIMEOUT, gotoAndWait } from "./helpers";

const asset = (ref: string, safety: string) => ({
    "bom-ref": ref,
    name: ref,
    cryptoProperties: { assetType: "related-crypto-material" },
    properties: [
        { name: "cosmian:object-type", value: "SymmetricKey" },
        { name: "cosmian:state", value: "Active" },
        { name: "cosmian:quantum-safety", value: safety },
        { name: "cosmian:hsm-resident", value: "false" },
    ],
});

const algorithm = { "bom-ref": "alg-aes-128", name: "AES-128", cryptoProperties: { assetType: "algorithm" } };

const page1 = {
    metadata: { properties: [{ name: "cosmian:cbom-next-offset", value: "2" }] },
    components: [algorithm, asset("asset-a", "at-risk"), asset("asset-b", "vulnerable")],
};
const page2 = { metadata: { properties: [] }, components: [algorithm, asset("asset-c", "safe")] };

async function mockCbom(page: Page, handler: (offset: number) => { status: number; json?: unknown; body?: string }): Promise<void> {
    await page.route("**/v1/inventory/cbom*", (route) => {
        const offset = Number(new URL(route.request().url()).searchParams.get("offset") ?? "0");
        return route.fulfill(handler(offset));
    });
}

test.describe("Cryptographic Inventory page", () => {
    test("lists the assets of the real server", async ({ page }) => {
        await gotoAndWait(page, "/ui/inventory");
        await expect(page.getByTestId("inventory-count-total")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(page.getByTestId("inventory-count-vulnerable")).toBeVisible();
        await expect(page.getByTestId("inventory-error")).toHaveCount(0);
    });

    test("merges the pages and counts the verdicts", async ({ page }) => {
        await mockCbom(page, (offset) => ({ status: 200, json: offset === 0 ? page1 : page2 }));
        await gotoAndWait(page, "/ui/inventory");
        await expect(page.getByTestId("inventory-count-total")).toContainText("3", { timeout: UI_READY_TIMEOUT });
        await expect(page.getByTestId("inventory-count-vulnerable")).toContainText("1");
        await expect(page.getByTestId("inventory-count-at-risk")).toContainText("1");
        await expect(page.getByTestId("inventory-count-safe")).toContainText("1");
        await expect(page.getByText("asset-c")).toBeVisible();
    });

    test("shows the refusal of a non Crypto Officer", async ({ page }) => {
        await mockCbom(page, () => ({ status: 401, body: "the cryptographic inventory is restricted to an active Crypto Officer" }));
        await gotoAndWait(page, "/ui/inventory");
        await expect(page.getByTestId("inventory-error")).toContainText("Crypto Officer", { timeout: UI_READY_TIMEOUT });
        await expect(page.getByTestId("submit-btn")).toBeVisible();
    });
});
