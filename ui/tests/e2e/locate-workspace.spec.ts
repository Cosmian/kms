import { expect, test } from "@playwright/test";
import { createRsaKeyPair, gotoAndWait, submitAndWaitForResponse, UI_READY_TIMEOUT } from "./helpers";

async function createTaggedSymKey(page: import("@playwright/test").Page, tag: string): Promise<string> {
    await gotoAndWait(page, "/ui/sym/keys/create");
    await page.locator('[data-testid="advanced-options-toggle"]').click();
    await page.locator("#tags").click();
    await page.keyboard.type(tag);
    await page.keyboard.press("Enter");
    const resp = await submitAndWaitForResponse(page);
    const match = resp.match(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i);
    expect(match).not.toBeNull();
    return match![0];
}

async function locateByTag(page: import("@playwright/test").Page, tag: string) {
    await gotoAndWait(page, "/ui/locate");
    await page.locator("#tags").click();
    await page.keyboard.type(tag);
    await page.keyboard.press("Enter");
    await submitAndWaitForResponse(page);
}

test.describe("Locate Master-Detail Workspace", () => {
    test("panel is closed by default, opens Splitter on desktop (>= 1024 px), closes via Esc/button, and falls back to Drawer below 1024 px", async ({
        page,
    }) => {
        await page.setViewportSize({ width: 1280, height: 800 });
        const tag = `e2e-loc-ws-${Date.now()}`;
        const keyId = await createTaggedSymKey(page, tag);

        await locateByTag(page, tag);

        // Closed by default: full-width table, no Splitter or detail panel mounted.
        await expect(page.locator('[data-testid="locate-splitter"]')).toHaveCount(0);
        await expect(page.locator('[data-testid="locate-detail-panel"]')).toHaveCount(0);

        const row = page.locator(".ant-table-tbody .ant-table-row", { hasText: keyId });
        await expect(row).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await row.click();

        await expect(page.locator('[data-testid="locate-splitter"]')).toBeVisible();
        await expect(page.locator('[data-testid="locate-panel-uid"]')).toHaveText(keyId);

        // Escape closes the panel when no overlay is open.
        await page.keyboard.press("Escape");
        await expect(page.locator('[data-testid="locate-detail-panel"]')).toHaveCount(0);

        // Re-open and close with the explicit header close button.
        await row.click();
        await expect(page.locator('[data-testid="locate-detail-panel"]')).toBeVisible();
        await page.locator('[data-testid="locate-panel-close"]').click();
        await expect(page.locator('[data-testid="locate-detail-panel"]')).toHaveCount(0);

        // Viewport < 1024 px falls back to Ant Design Drawer instead of horizontal Splitter.
        await page.setViewportSize({ width: 900, height: 800 });
        await row.click();
        await expect(page.locator('[data-testid="locate-splitter"]')).toHaveCount(0);
        await expect(page.locator('.ant-drawer-content [data-testid="locate-detail-panel"]')).toBeVisible();
    });

    test("in-place Crypto tab runs asymmetric Encrypt -> counterpart PrivateKey Decrypt round-trip without leaving Locate", async ({
        page,
    }) => {
        await page.setViewportSize({ width: 1366, height: 860 });
        const { pubKeyId, privKeyId } = await createRsaKeyPair(page);

        await gotoAndWait(page, "/ui/locate");
        await page.fill("#privateKeyId", privKeyId);
        await submitAndWaitForResponse(page);

        const pubRow = page.locator(".ant-table-tbody .ant-table-row", { hasText: pubKeyId });
        await expect(pubRow).toBeVisible({ timeout: UI_READY_TIMEOUT });
        // Wait for row enrichment so linked private_key_id metadata is populated before clicking.
        await expect(pubRow.locator("td").nth(1)).not.toHaveText(/^(N\/A|…)$/, { timeout: UI_READY_TIMEOUT });
        await pubRow.click();

        await expect(page.locator('[data-testid="locate-panel-uid"]')).toHaveText(pubKeyId);
        await page.locator('[data-testid="studio-input-text"]').fill("locate-inline-roundtrip");
        await page.locator('[data-testid="studio-submit-btn"]').click();
        await expect(page.locator('[data-testid="studio-output"]')).toBeVisible({ timeout: UI_READY_TIMEOUT });

        // Round-trip switches selection to linked privKeyId (fetching its row if needed) and decrypts in place.
        await page.locator('[data-testid="studio-roundtrip-btn"]').click();
        await expect(page.locator('[data-testid="locate-panel-uid"]')).toHaveText(privKeyId, {
            timeout: UI_READY_TIMEOUT,
        });
        await page.locator('[data-testid="studio-submit-btn"]').click();
        await expect(page.locator('[data-testid="studio-output"]')).toHaveText("locate-inline-roundtrip", {
            timeout: UI_READY_TIMEOUT,
        });
        await expect(page).toHaveURL(/\/ui\/locate$/);
    });

    test("Lifecycle tab toggles single contextual Archive <-> Recover button live, updates Rotation policy, and Destroys key", async ({
        page,
    }) => {
        await page.setViewportSize({ width: 1280, height: 800 });
        const tag = `e2e-loc-life-${Date.now()}`;
        const keyId = await createTaggedSymKey(page, tag);

        await locateByTag(page, tag);
        const row = page.locator(".ant-table-tbody .ant-table-row", { hasText: keyId });
        await expect(row).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await row.click();

        // Update inline rotation policy on the Rotation tab
        await page.locator('[data-testid="locate-tab-rotation"]').click();
        await page.locator('[data-testid="locate-rotation-interval-input"]').fill("86400");
        await page.locator('[data-testid="locate-save-rotation-btn"]').click();
        await expect(page.getByText("86400 s")).toBeVisible({ timeout: UI_READY_TIMEOUT });

        // Switch to Lifecycle tab: single contextual Archive <-> Recover button
        await page.locator('[data-testid="locate-tab-lifecycle"]').click();
        await expect(page.locator('[data-testid="locate-action-archive"]')).toBeVisible();
        await expect(page.locator('[data-testid="locate-action-recover"]')).toHaveCount(0);
        await expect(row.locator('[data-testid="locate-archived-tag"]')).toHaveCount(0);

        // Archive -> Archived badge appears on row & panel header, button flips to Recover
        await page.locator('[data-testid="locate-action-archive"]').click();
        await expect(row.locator('[data-testid="locate-archived-tag"]')).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(page.locator('[data-testid="locate-panel-archived-tag"]')).toBeVisible();
        await expect(page.locator('[data-testid="locate-action-recover"]')).toBeVisible();
        await expect(page.locator('[data-testid="locate-action-archive"]')).toHaveCount(0);

        // Recover -> Archived badge disappears, button flips back to Archive
        await page.locator('[data-testid="locate-action-recover"]').click();
        await expect(row.locator('[data-testid="locate-archived-tag"]')).toHaveCount(0, { timeout: UI_READY_TIMEOUT });
        await expect(page.locator('[data-testid="locate-action-archive"]')).toBeVisible();

        // Revoke then Destroy -> row removed and detail panel closed
        await page.locator('[data-testid="locate-action-revoke"]').click();
        await page.locator('[data-testid="locate-confirm-revoke"]').click();
        await expect(row).toContainText(/Compromised|Deactivated/, { timeout: UI_READY_TIMEOUT });

        await page.locator('[data-testid="locate-action-destroy"]').click();
        await page.locator('[data-testid="locate-confirm-destroy"]').click();
        await expect(row).toHaveCount(0, { timeout: UI_READY_TIMEOUT });
        await expect(page.locator('[data-testid="locate-detail-panel"]')).toHaveCount(0);
    });

    test("shared right-click context menu opens Attributes directly, and column customization enforces max 3 left-pinned columns with persistence", async ({
        page,
    }) => {
        await page.setViewportSize({ width: 1280, height: 800 });
        const tag = `e2e-loc-cols-${Date.now()}`;
        const keyId = await createTaggedSymKey(page, tag);

        await locateByTag(page, tag);
        const row = page.locator(".ant-table-tbody .ant-table-row", { hasText: keyId });
        await expect(row).toBeVisible({ timeout: UI_READY_TIMEOUT });

        // Right-click opens the single shared context menu -> View attributes
        await row.click({ button: "right" });
        await expect(page.locator('[data-testid="locate-ctx-attributes"]')).toBeVisible();
        await page.locator('[data-testid="locate-ctx-attributes"]').click();
        await expect(page.locator('[data-testid="locate-detail-panel"]')).toBeVisible();
        await expect(page.locator('[data-testid="locate-detail-panel"]').getByText("SymmetricKey").first()).toBeVisible({
            timeout: UI_READY_TIMEOUT,
        });
        await page.locator('[data-testid="locate-panel-close"]').click();

        // Customize columns: UID stays permanently locked first; pin State + Date (3 total), 4th is refused
        await page.locator('[data-testid="locate-customize-columns-btn"]').click();
        const thead = page.locator(".ant-table-thead");
        await expect(thead.locator('[data-testid="col-lock-object_id"]')).toBeDisabled();

        await thead.locator('[data-testid="col-lock-state"]').click();
        await thead.locator('[data-testid="col-lock-date"]').click();
        await expect(thead.locator('[data-testid="col-lock-object_type"]')).toBeDisabled();
        await expect(page.locator('[data-testid="locate-customize-hint"]')).toContainText(/At most 3 columns/i);

        const headerTexts = async () => (await thead.locator("th").allTextContents()).map((s) => s.trim()).filter(Boolean);
        expect((await headerTexts()).slice(0, 3)).toEqual(["UID", "State", "Date"]);

        // Reload and locate again: pinned column layout persists in localStorage
        await page.reload();
        await locateByTag(page, tag);
        expect((await headerTexts()).slice(0, 3)).toEqual(["UID", "State", "Date"]);

        // Reset restores original 7-column order
        await page.locator('[data-testid="locate-reset-columns-btn"]').click();
        expect(await headerTexts()).toEqual(["UID", "Type", "Algorithm", "Length", "Format", "State", "Date"]);
    });
});
