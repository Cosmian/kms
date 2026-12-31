/**
 * Attributes flow E2E tests.
 *
 * Covers:
 *   • navigate to get / set / delete / modify attribute pages (heading check)
 *   • get attributes of a freshly created symmetric key
 *   • link attributes (child_id): set → delete, set → modify
 *   • Name attribute (standard KMIP, fix for issue #746):
 *       - set
 *       - set → get (value readable, not hex bytes in VendorExtension)
 *       - set → modify → delete (full lifecycle)
 *   • custom attributes given at creation (sym key, RSA key pair) and several at once on the Set page
 *   • key_usage: set and modify succeed, delete rejected (usage mask is not deletable)
 *   • multiple link attributes set in one key
 *   • error handling: non-existent object ID returns a response (no UI crash)
 */
import { expect, test } from "@playwright/test";
import {
    UI_READY_TIMEOUT,
    addTag,
    createSymKey,
    extractCount,
    gotoAndWait,
    selectOption,
    selectOptionById,
    submitAndWaitForResponse,
} from "./helpers";

test.describe("Object attributes", () => {
    // ── Navigation smoke tests ────────────────────────────────────────────────

    test("navigate to attributes get page", async ({ page }) => {
        await gotoAndWait(page, "/ui/attributes/get");
        await expect(page.locator('[data-testid="submit-btn"]')).toBeVisible({ timeout: UI_READY_TIMEOUT });
    });

    test("navigate to attributes set page", async ({ page }) => {
        await gotoAndWait(page, "/ui/attributes/set");
        await expect(page.locator('[data-testid="submit-btn"]')).toBeVisible({ timeout: UI_READY_TIMEOUT });
    });

    test("navigate to attributes modify page", async ({ page }) => {
        await gotoAndWait(page, "/ui/attributes/modify");
        await expect(page.locator('[data-testid="submit-btn"]')).toBeVisible({ timeout: UI_READY_TIMEOUT });
    });

    test("navigate to attributes delete page", async ({ page }) => {
        await gotoAndWait(page, "/ui/attributes/delete");
        await expect(page.locator('[data-testid="submit-btn"]')).toBeVisible({ timeout: UI_READY_TIMEOUT });
    });

    // ── GetAttributes ─────────────────────────────────────────────────────────

    test("get attributes of a symmetric key", async ({ page }) => {
        const keyId = await createSymKey(page);

        await gotoAndWait(page, "/ui/attributes/get");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        const text = await submitAndWaitForResponse(page);
        // Any non-empty response is valid (should include the key's algorithm, length, etc.)
        expect(text.length).toBeGreaterThan(0);
    });

    // ── child_id link attribute ───────────────────────────────────────────────

    test("set and delete a child_id attribute on a key", async ({ page }) => {
        const keyId = await createSymKey(page);
        const placeholder = "00000000-0000-0000-0000-000000000001";

        // Set attribute ────────────────────────────────────────────────────────
        await gotoAndWait(page, "/ui/attributes/set");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        await selectOption(page, "attribute-name-select", "Child ID link");
        await page.fill('input[placeholder="Enter ID value"]', placeholder);
        const setText = await submitAndWaitForResponse(page);
        expect(setText).toMatch(/Attribute has been set for/i);

        // Delete attribute ─────────────────────────────────────────────────────
        await gotoAndWait(page, "/ui/attributes/delete");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        await selectOption(page, "attribute-name-select", "Child ID link");
        const deleteText = await submitAndWaitForResponse(page);
        expect(deleteText).toMatch(/has been deleted for/i);
    });

    test("set a typed custom attribute then locate it", async ({ page }) => {
        const keyId = await createSymKey(page);
        const name = `e2e-${Date.now()}`;

        await gotoAndWait(page, "/ui/attributes/set");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        await selectOption(page, "attribute-name-select", "Custom (Vendor) Attribute");
        await page.fill('[data-testid="vendor-identification-input"]', "acme");
        await page.fill('[data-testid="vendor-attribute-name-input"]', name);
        await page.fill('[data-testid="vendor-attribute-value-input"]', "prod");
        const setText = await submitAndWaitForResponse(page);
        expect(setText).toMatch(/Attribute has been set for/i);

        // The attribute was stored as text: only the text type finds it
        await gotoAndWait(page, "/ui/locate");
        await addTag(page, "#vendorAttributes", `acme:${name}=text:prod`);
        const text = await submitAndWaitForResponse(page);
        expect(extractCount(text)).toBe(1);
    });

    test("create a sym key with several custom attributes from the form, then locate it", async ({ page }) => {
        const name = `e2e-create-${Date.now()}`;
        await gotoAndWait(page, "/ui/sym/keys/create");
        await expect(page.locator(".ant-select-selection-item").first()).not.toHaveText("", { timeout: UI_READY_TIMEOUT });
        await addTag(page, "#vendorAttributes", `acme:${name}-dept=text:finance`);
        await addTag(page, "#vendorAttributes", `acme:${name}-level=integer:7`);
        expect(await submitAndWaitForResponse(page)).toMatch(/has been created/i);

        // Both attributes were stored with the key itself: the same two filters find it
        await gotoAndWait(page, "/ui/locate");
        await addTag(page, "#vendorAttributes", `acme:${name}-dept=text:finance`);
        await addTag(page, "#vendorAttributes", `acme:${name}-level=integer:7`);
        expect(extractCount(await submitAndWaitForResponse(page))).toBe(1);

        // A different value of the second attribute matches nothing
        await gotoAndWait(page, "/ui/locate");
        await addTag(page, "#vendorAttributes", `acme:${name}-dept=text:finance`);
        await addTag(page, "#vendorAttributes", `acme:${name}-level=integer:8`);
        expect(extractCount(await submitAndWaitForResponse(page))).toBe(0);
    });

    test("both keys of a new RSA key pair carry the custom attribute", async ({ page }) => {
        const name = `e2e-pair-${Date.now()}`;
        await gotoAndWait(page, "/ui/rsa/keys/create");
        await addTag(page, "#vendorAttributes", `acme:${name}=text:pair`);
        expect(await submitAndWaitForResponse(page)).toMatch(/Key pair has been created/i);

        await gotoAndWait(page, "/ui/locate");
        await addTag(page, "#vendorAttributes", `acme:${name}=text:pair`);
        expect(extractCount(await submitAndWaitForResponse(page))).toBe(2);
    });

    test("a malformed custom attribute in a create form is rejected", async ({ page }) => {
        await gotoAndWait(page, "/ui/sym/keys/create");
        await expect(page.locator(".ant-select-selection-item").first()).not.toHaveText("", { timeout: UI_READY_TIMEOUT });
        await addTag(page, "#vendorAttributes", "acme:n=integer:abc");
        expect(await submitAndWaitForResponse(page)).toMatch(/not a valid integer value/i);
    });

    test("set several custom attributes in one submission", async ({ page }) => {
        const keyId = await createSymKey(page);
        const name = `e2e-many-${Date.now()}`;
        await gotoAndWait(page, "/ui/attributes/set");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        await selectOption(page, "attribute-name-select", "Custom (Vendor) Attribute");
        await page.fill('[data-testid="vendor-identification-input"]', "acme");
        await page.fill('[data-testid="vendor-attribute-name-input"]', `${name}-a`);
        await page.fill('[data-testid="vendor-attribute-value-input"]', "one");
        await addTag(page, "#vendorAttributes", `acme:${name}-b=integer:2`);
        await addTag(page, "#vendorAttributes", `acme:${name}-c=boolean:true`);
        expect(await submitAndWaitForResponse(page)).toMatch(/Attribute has been set for/i);

        await gotoAndWait(page, "/ui/locate");
        await addTag(page, "#vendorAttributes", `acme:${name}-a=text:one`);
        await addTag(page, "#vendorAttributes", `acme:${name}-b=integer:2`);
        await addTag(page, "#vendorAttributes", `acme:${name}-c=boolean:true`);
        expect(extractCount(await submitAndWaitForResponse(page))).toBe(1);
    });

    test("a custom attribute value that does not fit its type is rejected", async ({ page }) => {
        const keyId = await createSymKey(page);
        const name = `e2e-${Date.now()}`;

        const openForm = async () => {
            await gotoAndWait(page, "/ui/attributes/set");
            await page.fill('input[placeholder="Enter object ID"]', keyId);
            await selectOption(page, "attribute-name-select", "Custom (Vendor) Attribute");
            await page.fill('[data-testid="vendor-identification-input"]', "acme");
            await page.fill('[data-testid="vendor-attribute-name-input"]', name);
            await selectOption(page, "vendor-attribute-type-select", "integer");
        };

        // not a number, then one past i32::MAX: neither request reaches the server.
        // A fresh form per value, so the previous response panel cannot be read.
        for (const value of ["abc", "2147483648"]) {
            await openForm();
            await page.fill('[data-testid="vendor-attribute-value-input"]', value);
            const text = await submitAndWaitForResponse(page);
            expect(text).toMatch(/not a valid integer value/i);
        }

        // i32::MAX is accepted and found as an Integer, not as a LongInteger
        await openForm();
        await page.fill('[data-testid="vendor-attribute-value-input"]', "2147483647");
        expect(await submitAndWaitForResponse(page)).toMatch(/Attribute has been set for/i);
        await gotoAndWait(page, "/ui/locate");
        await addTag(page, "#vendorAttributes", `acme:${name}=long-integer:2147483647`);
        expect(extractCount(await submitAndWaitForResponse(page))).toBe(0);
        await gotoAndWait(page, "/ui/locate");
        await addTag(page, "#vendorAttributes", `acme:${name}=integer:2147483647`);
        expect(extractCount(await submitAndWaitForResponse(page))).toBe(1);
    });

    test("set then modify a child_id attribute on a key", async ({ page }) => {
        const keyId = await createSymKey(page);
        const initialId = "00000000-0000-0000-0000-000000000002";
        const modifiedId = "00000000-0000-0000-0000-000000000003";

        // Set initial attribute ────────────────────────────────────────────────
        await gotoAndWait(page, "/ui/attributes/set");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        await selectOption(page, "attribute-name-select", "Child ID link");
        await page.fill('input[placeholder="Enter ID value"]', initialId);
        const setText = await submitAndWaitForResponse(page);
        expect(setText).toMatch(/Attribute has been set for/i);

        // Modify attribute to a new value ──────────────────────────────────────
        await gotoAndWait(page, "/ui/attributes/modify");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        await selectOption(page, "attribute-name-select", "Child ID link");
        await page.fill('input[placeholder="Enter ID value"]', modifiedId);
        const modifyText = await submitAndWaitForResponse(page);
        expect(modifyText).toMatch(/Attribute has been modified for/i);
    });

    // ── Name attribute (standard KMIP — fix for issue #746) ──────────────────
    //
    // Before the fix, using --attribute-name Name stored the value as a
    // VendorAttribute (hex bytes), not as the standard KMIP Name attribute.
    // These tests verify the correct end-to-end behaviour: the Name attribute
    // must be readable as plain text, not hidden inside VendorExtension.

    test("set a Name attribute on a symmetric key", async ({ page }) => {
        const keyId = await createSymKey(page);

        await gotoAndWait(page, "/ui/attributes/set");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        await selectOption(page, "attribute-name-select", "Name");
        await page.fill('input[placeholder="Enter object name"]', "e2e-test-key-name");
        const setText = await submitAndWaitForResponse(page);
        expect(setText).toMatch(/Attribute has been set for/i);
    });

    test("Name attribute is stored as standard KMIP attribute: value readable in get response", async ({ page }) => {
        const keyId = await createSymKey(page);
        const nameValue = "e2e-kmip-name-readable";

        // Set ──────────────────────────────────────────────────────────────────
        await gotoAndWait(page, "/ui/attributes/set");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        await selectOption(page, "attribute-name-select", "Name");
        await page.fill('input[placeholder="Enter object name"]', nameValue);
        const setText = await submitAndWaitForResponse(page);
        expect(setText).toMatch(/Attribute has been set for/i);

        // Get ──────────────────────────────────────────────────────────────────
        // The name must appear as readable text (not hex bytes buried in
        // VendorExtension, which was the pre-fix behaviour).
        await gotoAndWait(page, "/ui/attributes/get");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        const getText = await submitAndWaitForResponse(page);
        expect(getText).toContain(nameValue);
    });

    test("Name attribute full lifecycle: set → modify → get → delete", async ({ page }) => {
        const keyId = await createSymKey(page);
        const initialName = "initial-name-e2e";
        const modifiedName = "modified-name-e2e";

        // Set ──────────────────────────────────────────────────────────────────
        await gotoAndWait(page, "/ui/attributes/set");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        await selectOption(page, "attribute-name-select", "Name");
        await page.fill('input[placeholder="Enter object name"]', initialName);
        const setText = await submitAndWaitForResponse(page);
        expect(setText).toMatch(/Attribute has been set for/i);

        // Modify ───────────────────────────────────────────────────────────────
        await gotoAndWait(page, "/ui/attributes/modify");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        await selectOption(page, "attribute-name-select", "Name");
        await page.fill('input[placeholder="Enter object name"]', modifiedName);
        const modifyText = await submitAndWaitForResponse(page);
        expect(modifyText).toMatch(/Attribute has been modified for/i);

        // Get: modified name must be present, initial name must be gone ─────────
        await gotoAndWait(page, "/ui/attributes/get");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        const getAfterModify = await submitAndWaitForResponse(page);
        expect(getAfterModify).toContain(modifiedName);
        expect(getAfterModify).not.toContain(initialName);

        // Delete ───────────────────────────────────────────────────────────────
        // Deletes all Name entries on the object (by tag reference).
        await gotoAndWait(page, "/ui/attributes/delete");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        await selectOption(page, "attribute-name-select", "Name");
        const deleteText = await submitAndWaitForResponse(page);
        expect(deleteText).toMatch(/has been deleted for/i);
    });

    test("set Name attribute then delete it: get response no longer contains name", async ({ page }) => {
        const keyId = await createSymKey(page);
        const nameValue = "transient-name-e2e";

        // Set
        await gotoAndWait(page, "/ui/attributes/set");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        await selectOption(page, "attribute-name-select", "Name");
        await page.fill('input[placeholder="Enter object name"]', nameValue);
        await submitAndWaitForResponse(page);

        // Delete
        await gotoAndWait(page, "/ui/attributes/delete");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        await selectOption(page, "attribute-name-select", "Name");
        const deleteText = await submitAndWaitForResponse(page);
        expect(deleteText).toMatch(/has been deleted for/i);

        // Get: name must no longer appear
        await gotoAndWait(page, "/ui/attributes/get");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        const getAfterDelete = await submitAndWaitForResponse(page);
        expect(getAfterDelete).not.toContain(nameValue);
    });

    // ── Key Usage ─────────────────────────────────────────────────────────────

    test("delete of a key_usage attribute is rejected as read-only", async ({ page }) => {
        const keyId = await createSymKey(page);

        // Set usage to Encrypt ─────────────────────────────────────────────────
        await gotoAndWait(page, "/ui/attributes/set");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        await selectOption(page, "attribute-name-select", "Key Usage");
        await selectOptionById(page, "#attribute_value", "Encrypt");
        const setText = await submitAndWaitForResponse(page);
        expect(setText).toMatch(/Attribute has been set for/i);

        // Delete by CryptographicUsageMask tag ────────────────────────────────
        await gotoAndWait(page, "/ui/attributes/delete");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        await selectOption(page, "attribute-name-select", "Key Usage");
        const deleteText = await submitAndWaitForResponse(page);
        // Cryptographic Usage Mask is server-managed: deletion is refused.
        expect(deleteText).toMatch(/Attribute_Read_Only|Read_Only_Attribute/);
    });

    test("modify key_usage attribute", async ({ page }) => {
        const keyId = await createSymKey(page);

        // Set to Sign ──────────────────────────────────────────────────────────
        await gotoAndWait(page, "/ui/attributes/set");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        await selectOption(page, "attribute-name-select", "Key Usage");
        await selectOptionById(page, "#attribute_value", "Sign");
        const setText = await submitAndWaitForResponse(page);
        expect(setText).toMatch(/Attribute has been set for/i);

        // Modify to Decrypt ────────────────────────────────────────────────────
        await gotoAndWait(page, "/ui/attributes/modify");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        await selectOption(page, "attribute-name-select", "Key Usage");
        await selectOptionById(page, "#attribute_value", "Decrypt");
        const modifyText = await submitAndWaitForResponse(page);
        expect(modifyText).toMatch(/Attribute has been modified for/i);
    });

    // ── Multiple link attributes on a single key ──────────────────────────────

    test("set multiple link attributes (public_key_id and certificate_id) on a key", async ({ page }) => {
        const keyId = await createSymKey(page);
        const pubKeyId = "00000000-0000-0000-0000-000000000010";
        const certId = "00000000-0000-0000-0000-000000000011";

        // Set public_key_id ────────────────────────────────────────────────────
        await gotoAndWait(page, "/ui/attributes/set");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        await selectOption(page, "attribute-name-select", "Public Key ID link");
        await page.fill('input[placeholder="Enter ID value"]', pubKeyId);
        const setPubKey = await submitAndWaitForResponse(page);
        expect(setPubKey).toMatch(/Attribute has been set for/i);

        // Set certificate_id ───────────────────────────────────────────────────
        await gotoAndWait(page, "/ui/attributes/set");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        await selectOption(page, "attribute-name-select", "Certificate ID link");
        await page.fill('input[placeholder="Enter ID value"]', certId);
        const setCert = await submitAndWaitForResponse(page);
        expect(setCert).toMatch(/Attribute has been set for/i);

        // Get: both IDs must appear in response ────────────────────────────────
        await gotoAndWait(page, "/ui/attributes/get");
        await page.fill('input[placeholder="Enter object ID"]', keyId);
        const getText = await submitAndWaitForResponse(page);
        expect(getText).toContain(pubKeyId);
        expect(getText).toContain(certId);
    });

    // ── Error handling ────────────────────────────────────────────────────────

    test("get attributes with non-existent object ID returns a response without crashing", async ({ page }) => {
        await gotoAndWait(page, "/ui/attributes/get");
        await page.fill('input[placeholder="Enter object ID"]', "00000000-0000-0000-0000-000000000000");
        const text = await submitAndWaitForResponse(page);
        // UI must not crash; it must show something (error message or empty result).
        expect(text.length).toBeGreaterThan(0);
    });

    test("set attribute with non-existent object ID returns an error response", async ({ page }) => {
        await gotoAndWait(page, "/ui/attributes/set");
        await page.fill('input[placeholder="Enter object ID"]', "00000000-0000-0000-0000-000000000000");
        await selectOption(page, "attribute-name-select", "Child ID link");
        await page.fill('input[placeholder="Enter ID value"]', "00000000-0000-0000-0000-000000000001");
        const text = await submitAndWaitForResponse(page);
        // Should report an error (object not found).
        expect(text.length).toBeGreaterThan(0);
        expect(text.toLowerCase()).toMatch(/error|not found|failed/i);
    });
});
