/**
 * Archive / Recover flow E2E tests (KMIP Archive §6.1.4, Recover §6.1.42).
 *
 * Archive only sets the Archive Date: the State is unchanged and the object stays
 * on-line, so Locate still returns it with an extra "Archived" tag next to its State.
 *
 * CLI equivalents:
 *   ckms archive --id <UID>
 *   ckms recover --id <UID>
 */
import { expect, test, type Page } from "@playwright/test";
import { ARCHIVE_ROUTES } from "./routes";
import { UI_READY_TIMEOUT, extractUuid, gotoAndWait, submitAndWaitForResponse } from "./helpers";

const [ARCHIVE, RECOVER] = ARCHIVE_ROUTES.map((r) => r.path);
// The Archived tag comes from the per-row GetAttributes enrichment, which lands after the row.
const ENRICH_TIMEOUT = 30_000;

async function typeTag(page: Page, tag: string): Promise<void> {
    await page.locator("#tags").click();
    await page.keyboard.type(tag);
    await page.keyboard.press("Enter");
    await expect(page.getByText(tag, { exact: true }).last()).toBeVisible({ timeout: UI_READY_TIMEOUT });
}

async function createTaggedSymKey(page: Page, tag: string): Promise<string> {
    await gotoAndWait(page, "/ui/sym/keys/create");
    await expect(page.locator(".ant-select-selection-item").first()).not.toHaveText("", { timeout: UI_READY_TIMEOUT });
    await typeTag(page, tag);
    const text = await submitAndWaitForResponse(page);
    expect(text).toMatch(/has been created/i);
    const id = extractUuid(text);
    expect(id).not.toBeNull();
    return id!;
}

async function runOn(page: Page, path: string, objectId: string): Promise<string> {
    await gotoAndWait(page, path);
    await page.getByTestId("archive-object-id").fill(objectId);
    return submitAndWaitForResponse(page);
}

/** Locate the key by its tag and return its table row once enrichment has filled the Type column. */
async function locateRow(page: Page, tag: string, keyId: string) {
    await gotoAndWait(page, "/ui/locate");
    await typeTag(page, tag);
    await submitAndWaitForResponse(page);
    const row = page.locator(".ant-table-tbody .ant-table-row", { hasText: keyId });
    await expect(row).toBeVisible({ timeout: UI_READY_TIMEOUT });
    await expect(row.locator("td").nth(1)).toHaveText(/SymmetricKey/, { timeout: ENRICH_TIMEOUT });
    return row;
}

test.describe("Archive and Recover", () => {
    test("archive keeps the State, tags the key in Locate, and recover removes the tag", async ({ page }) => {
        const tag = `e2e-archive-${Date.now()}`;
        const keyId = await createTaggedSymKey(page, tag);

        const archived = await runOn(page, ARCHIVE, keyId);
        expect(archived).toMatch(/has been archived/i);
        expect(archived).toContain(keyId);

        let row = await locateRow(page, tag, keyId);
        await expect(row).toContainText("Active");
        await expect(row.getByTestId("locate-archived-tag")).toBeVisible({ timeout: ENRICH_TIMEOUT });

        // Archiving twice is refused by the server.
        expect(await runOn(page, ARCHIVE, keyId)).toMatch(/Object_Archived/);

        const recovered = await runOn(page, RECOVER, keyId);
        expect(recovered).toMatch(/has been recovered/i);
        expect(recovered).toContain(keyId);

        row = await locateRow(page, tag, keyId);
        await expect(row).toContainText("Active");
        await expect(row.getByTestId("locate-archived-tag")).toHaveCount(0);
    });

    test("archive by tags", async ({ page }) => {
        const tag = `e2e-archive-tag-${Date.now()}`;
        const keyId = await createTaggedSymKey(page, tag);

        await gotoAndWait(page, ARCHIVE);
        await typeTag(page, tag);
        const text = await submitAndWaitForResponse(page);
        expect(text).toMatch(/has been archived/i);
        expect(text).toContain(keyId);
    });

    test("recover of a key that is not archived succeeds", async ({ page }) => {
        const keyId = await createTaggedSymKey(page, `e2e-recover-noop-${Date.now()}`);
        expect(await runOn(page, RECOVER, keyId)).toMatch(/has been recovered/i);
    });

    test("archive of an unknown object shows the server error", async ({ page }) => {
        const text = await runOn(page, ARCHIVE, `e2e-unknown-${Date.now()}`);
        expect(text).toMatch(/Archive failed/i);
        expect(text).toMatch(/Item_Not_Found|not found/i);
    });

    test("submitting an empty form asks for an identifier", async ({ page }) => {
        for (const path of [ARCHIVE, RECOVER]) {
            await gotoAndWait(page, path);
            await expect(page.getByTestId("submit-btn")).toBeVisible({ timeout: UI_READY_TIMEOUT });
            expect(await submitAndWaitForResponse(page)).toMatch(/Missing object identifier/i);
        }
    });

    test("the Locate State filter offers only the six KMIP states", async ({ page }) => {
        await gotoAndWait(page, "/ui/locate");
        await expect(page.getByTestId("submit-btn")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await page.locator("#state").click({ force: true });
        const dropdown = page.locator(".ant-select-dropdown:not(.ant-select-dropdown-hidden)");
        await expect(dropdown.locator('.ant-select-item-option[title="Active"]')).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(dropdown.locator('.ant-select-item-option[title="Archived"]')).toHaveCount(0);
    });
});
