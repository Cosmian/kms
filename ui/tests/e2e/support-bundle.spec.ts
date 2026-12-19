import { expect, test, type Page } from "@playwright/test";
import { gotoAndWait } from "./helpers";

async function mockUiConfig(page: Page) {
    await page.route("**/ui/config", async (route) => {
        const origin = route.request().headers().origin;
        const headers = origin ? { "access-control-allow-origin": origin, "access-control-allow-credentials": "true" } : undefined;
        await route.fulfill({ headers, json: { kv: false, hsm: false, google_cse: false, crypto_officer: true } });
    });
}

async function mockBundle(page: Page, response: { status: number; contentType: string; body: Buffer | string }) {
    await page.route("**/support/bundle", async (route) => {
        const origin = route.request().headers().origin;
        const headers = origin ? { "access-control-allow-origin": origin, "access-control-allow-credentials": "true" } : undefined;
        await route.fulfill({ headers, ...response });
    });
}

test("downloads the archive", async ({ page }) => {
    await mockUiConfig(page);
    await mockBundle(page, { status: 200, contentType: "application/gzip", body: Buffer.from([0x1f, 0x8b, 8, 0]) });
    await gotoAndWait(page, "/ui/support-bundle");

    const download = page.waitForEvent("download");
    await page.getByTestId("support-bundle-download").click();
    expect((await download).suggestedFilename()).toMatch(/^kms-support-bundle-\d{8}-\d{6}\.tar\.gz$/);
});

test("shows the server refusal", async ({ page }) => {
    await mockUiConfig(page);
    await mockBundle(page, {
        status: 401,
        contentType: "text/plain",
        body: "downloading a support bundle requires an active Crypto Officer",
    });
    await gotoAndWait(page, "/ui/support-bundle");

    await page.getByTestId("support-bundle-download").click();
    await expect(page.getByTestId("support-bundle-error")).toContainText("Crypto Officer");
});
