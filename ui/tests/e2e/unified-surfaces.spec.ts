/**
 * Unified Create / Import (`/ui/create-import`) and verb-first Crypto Studio (`/ui/crypto-studio`) E2E tests.
 *
 * Covers:
 *   • progressive disclosure (`forceRender: true`) on Create forms
 *   • unified key creation across Symmetric, EC, and PQC families + FIPS gating of OpenPGP/FPE
 *   • verb-first Crypto Studio:
 *       - Symmetric AES-GCM Encrypt → Decrypt round-trip
 *       - PQC ML-KEM Encapsulate → Decapsulate round-trip (kept distinct from Encrypt/Decrypt)
 *       - EC Sign → Verify round-trip + invalid signature rejection
 *       - Keyless SHA-256 Hash against NIST vector
 *       - Empty input validation error
 *       - FPE-FF1 dynamic alphabet round-trip and odd-length tweak rejection (non-FIPS)
 */
import { expect, test, type Page } from "@playwright/test";
import { UI_READY_TIMEOUT, extractUuid, extractUuidAfterLabel, gotoAndWait, selectOption, submitAndWaitForResponse } from "./helpers";

const FIPS_MODE = process.env.PLAYWRIGHT_FIPS_MODE === "true";

async function forceFipsMode(page: Page, fipsMode: boolean): Promise<void> {
    await page.route("**/server-info", async (route) => {
        const response = await route.fetch();
        const info = (await response.json()) as Record<string, unknown>;
        await route.fulfill({ response, json: { ...info, fips_mode: fipsMode } });
    });
}

test.describe("Unified Create / Import (/ui/create-import)", () => {
    test("creates an AES-256 key with collapsed advanced options, and expands advanced options on demand", async ({ page }) => {
        await gotoAndWait(page, "/ui/create-import");
        await expect(page.getByTestId("create-import-page")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(page.locator(".ant-select-selection-item").first()).not.toHaveText("", { timeout: UI_READY_TIMEOUT });

        // Advanced fields stay collapsed initially.
        await expect(page.getByTestId("activation-date")).toBeHidden();

        const createdText = await submitAndWaitForResponse(page);
        expect(createdText).toMatch(/has been created/i);
        expect(extractUuid(createdText)).not.toBeNull();

        // Expanding advanced options reveals validity dates and rotation controls.
        await page.getByTestId("advanced-options-toggle").click();
        await expect(page.getByTestId("activation-date")).toBeVisible();
    });

    test("hides non-FIPS families and sanitizes non-FIPS query params when server is in FIPS mode", async ({ page }) => {
        await forceFipsMode(page, true);
        await gotoAndWait(page, "/ui/create-import?tab=create&family=pgp");
        await expect(page.getByTestId("create-family-sym")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(page.getByTestId("create-family-pqc")).toBeVisible();
        await expect(page.getByTestId("create-family-pgp")).toHaveCount(0);
        await expect(page.getByTestId("create-family-fpe")).toHaveCount(0);
        // Fell back safely to the Symmetric create form.
        await expect(page.getByTestId("sym-algorithm-select")).toBeVisible();
    });

    test("keeps required HSS/LMS fields outside the collapsed section on PQC create", async ({ page }) => {
        test.skip(FIPS_MODE, "HSS/LMS is non-FIPS only");
        await gotoAndWait(page, "/ui/create-import?tab=create&family=pqc");
        await selectOption(page, "pqc-algorithm-select", "HSS/LMS (HSM only)");
        await expect(page.getByTestId("pqc-hss-private-key-id")).toBeVisible();
        await expect(page.getByTestId("pqc-hss-parameters")).toBeVisible();
        // Rare KMIP fields remain collapsed.
        await expect(page.getByTestId("activation-date")).toBeHidden();
    });
});

test.describe("Verb-first Crypto Studio (/ui/crypto-studio)", () => {
    test("Symmetric AES-GCM Encrypt then round-trip Decrypt restores original UTF-8 text", async ({ page }) => {
        await gotoAndWait(page, "/ui/create-import");
        await expect(page.locator(".ant-select-selection-item").first()).not.toHaveText("", { timeout: UI_READY_TIMEOUT });
        const keyId = extractUuid(await submitAndWaitForResponse(page))!;
        expect(keyId).toBeTruthy();

        const messageText = "Eviden KMS Milestone 1 round-trip payload";
        await gotoAndWait(page, `/ui/crypto-studio?verb=encrypt&key=${encodeURIComponent(keyId)}`);
        await expect(page.getByTestId("studio-key-metadata")).toContainText(/SymmetricKey/i, { timeout: UI_READY_TIMEOUT });

        await page.getByTestId("studio-input-text").fill(messageText);
        await page.getByTestId("studio-submit-btn").click();
        await expect(page.getByTestId("studio-output")).not.toHaveText("", { timeout: UI_READY_TIMEOUT });

        // Hand ciphertext directly to Decrypt.
        await page.getByTestId("studio-roundtrip-btn").click();
        await expect(page).toHaveURL(/verb=decrypt/);
        await page.getByTestId("studio-submit-btn").click();
        await expect(page.getByTestId("studio-output")).toHaveText(messageText, { timeout: UI_READY_TIMEOUT });
    });

    test("PQC ML-KEM Encapsulate (no plaintext) then round-trip Decapsulate recovers identical shared secret", async ({ page }) => {
        await gotoAndWait(page, "/ui/create-import?tab=create&family=pqc");
        await selectOption(page, "pqc-algorithm-select", "ML-KEM-512");
        const created = await submitAndWaitForResponse(page);
        const privId = extractUuidAfterLabel(created, "Private key Id")!;
        const pubId = extractUuidAfterLabel(created, "Public key Id")!;
        expect(privId).toBeTruthy();
        expect(pubId).toBeTruthy();

        await gotoAndWait(page, `/ui/crypto-studio?verb=encapsulate&key=${encodeURIComponent(pubId)}`);
        await expect(page.getByTestId("studio-kem-encapsulate-hint")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        // Encapsulate never asks for plaintext input.
        await expect(page.getByTestId("studio-input-text")).toHaveCount(0);

        await page.getByTestId("studio-submit-btn").click();
        await expect(page.getByTestId("studio-output")).not.toHaveText("", { timeout: UI_READY_TIMEOUT });
        await page.getByTestId("studio-reveal-secret").click();
        const encapSecret = (await page.getByTestId("studio-secret-output").textContent())?.trim();
        expect(encapSecret).toMatch(/^[0-9a-f]{64}$/);

        // Round-trip switches verb to decapsulate and resolves linked private key automatically.
        await page.getByTestId("studio-roundtrip-btn").click();
        await expect(page).toHaveURL(/verb=decapsulate/);
        await expect(page.getByTestId("studio-key-id-input")).toHaveValue(privId);

        await page.getByTestId("studio-submit-btn").click();
        await expect(page.getByTestId("studio-secret-output")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await page.getByTestId("studio-reveal-secret").click();
        const decapSecret = (await page.getByTestId("studio-secret-output").textContent())?.trim();
        expect(decapSecret).toBe(encapSecret);
    });

    test("EC Sign then round-trip Verify succeeds and rejects tampered data", async ({ page }) => {
        await gotoAndWait(page, "/ui/create-import?tab=create&family=ec");
        await expect(page.getByTestId("ec-curve-select")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        const created = await submitAndWaitForResponse(page);
        const privId = extractUuidAfterLabel(created, "Private key Id")!;
        const pubId = extractUuidAfterLabel(created, "Public key Id")!;

        await gotoAndWait(page, `/ui/crypto-studio?verb=sign&key=${encodeURIComponent(privId)}`);
        await expect(page.getByTestId("studio-key-metadata")).toContainText(/PrivateKey/i, { timeout: UI_READY_TIMEOUT });
        await page.getByTestId("studio-input-text").fill("signed-document-v1");
        await page.getByTestId("studio-submit-btn").click();
        await expect(page.getByTestId("studio-output")).not.toHaveText("", { timeout: UI_READY_TIMEOUT });

        // Round-trip switches to Verify and linked public key.
        await page.getByTestId("studio-roundtrip-btn").click();
        await expect(page).toHaveURL(/verb=verify/);
        await expect(page.getByTestId("studio-key-id-input")).toHaveValue(pubId);

        await page.getByTestId("studio-submit-btn").click();
        await expect(page.getByTestId("studio-verify-result")).toContainText(/Signature is valid/i, { timeout: UI_READY_TIMEOUT });

        // Tamper with the signed message -> verification must fail.
        await page.getByTestId("studio-input-text").fill("signed-document-TAMPERED");
        await page.getByTestId("studio-submit-btn").click();
        await expect(page.getByTestId("studio-verify-result")).toContainText(/invalid signature/i, { timeout: UI_READY_TIMEOUT });
    });

    test("Keyless Hash computes NIST SHA-256 vector and rejects empty input", async ({ page }) => {
        await gotoAndWait(page, "/ui/crypto-studio?verb=hash");
        await expect(page.getByTestId("studio-key-id-input")).toHaveCount(0);

        // Negative: empty input surfaces an inline error alert.
        await page.getByTestId("studio-submit-btn").click();
        await expect(page.getByTestId("studio-error-alert")).toBeVisible();

        // Positive: SHA-256("abc")
        await page.getByTestId("studio-input-text").fill("abc");
        await page.getByTestId("studio-submit-btn").click();
        await expect(page.getByTestId("studio-output")).toHaveText("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", {
            timeout: UI_READY_TIMEOUT,
        });
    });

    test("FPE-FF1 dynamic alphabet round-trip and odd-length tweak rejection", async ({ page }) => {
        test.skip(FIPS_MODE, "FPE is non-FIPS only");

        await gotoAndWait(page, "/ui/create-import?tab=create&family=fpe");
        const fpeKeyId = extractUuid(await submitAndWaitForResponse(page))!;
        expect(fpeKeyId).toBeTruthy();

        await gotoAndWait(page, `/ui/crypto-studio?verb=encrypt&key=${encodeURIComponent(fpeKeyId)}`);
        await expect(page.getByTestId("studio-fpe-datatype")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await selectOption(page, "studio-fpe-alphabet", "Numeric (0-9)");

        // Negative: odd-length hex tweak is rejected client-side.
        await page.getByTestId("studio-input-text").fill("4111222233334444");
        await page.getByTestId("studio-fpe-tweak").fill("abc");
        await page.getByTestId("studio-submit-btn").click();
        await expect(page.getByTestId("studio-error-alert")).toBeVisible();

        // Positive: valid tweak encrypts preserving 16-digit length and decrypts back.
        await page.getByTestId("studio-fpe-tweak").fill("00112233");
        await page.getByTestId("studio-submit-btn").click();
        const ct = (await page.getByTestId("studio-output").textContent())?.trim() ?? "";
        expect(ct).toHaveLength(16);
        expect(ct).not.toBe("4111222233334444");

        await page.getByTestId("studio-roundtrip-btn").click();
        await page.getByTestId("studio-submit-btn").click();
        await expect(page.getByTestId("studio-output")).toHaveText("4111222233334444", { timeout: UI_READY_TIMEOUT });
    });
});
