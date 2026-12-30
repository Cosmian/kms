/**
 * Symmetric encrypt / decrypt E2E roundtrip tests.
 *
 * These tests prove that the UI can:
 *   1. Create a symmetric key
 *   2. Encrypt a file with that key (server-side, AES-GCM)
 *   3. Decrypt the encrypted file back to the original plaintext
 *
 * This validates the full WASM → KMIP → KMS pipeline for symmetric
 * cryptographic operations, equivalent to:
 *   ckms sym keys create
 *   ckms sym encrypt -k <id> plain.txt -o plain.txt.enc
 *   ckms sym decrypt -k <id> plain.txt.enc -o plain.txt
 */
import { expect, test } from "@playwright/test";
import * as fs from "fs";
import {
    createSymKey,
    gotoAndWait,
    selectOption,
    submitAndWaitForDownload,
    submitAndWaitForResponse,
    uploadFile,
    writeTempFile,
} from "./helpers";

const PLAINTEXT = "Hello Cosmian KMS – Symmetric E2E roundtrip test!";
const FIPS_MODE = process.env.PLAYWRIGHT_FIPS_MODE === "true";
// NIST SP 800-38A / 38C modes, offered by non-FIPS servers only.
const SP800_38_MODES = ["AES-CTR", "AES-CFB", "AES-OFB", "AES-CCM"];

test.describe("Symmetric encrypt → decrypt roundtrip", () => {
    test("AES-GCM encrypt then decrypt preserves plaintext", async ({ page }) => {
        // ── 1. Create key ────────────────────────────────────────────────
        const keyId = await createSymKey(page);

        // ── 2. Encrypt ──────────────────────────────────────────────────
        const plainFile = writeTempFile("sym-plain.txt", PLAINTEXT);
        await gotoAndWait(page, "/ui/sym/encrypt");
        await uploadFile(page, plainFile);
        await page.fill('input[placeholder="Enter key ID"]', keyId);
        // Default algorithm is AES-GCM
        const { text: encText, download: encDownload } = await submitAndWaitForDownload(page);
        expect(encText).toMatch(/encrypted/i);
        const encPath = await encDownload.path();
        expect(encPath).not.toBeNull();

        // Encrypted file should be larger than plaintext (has IV + tag)
        const encBytes = fs.readFileSync(encPath!);
        expect(encBytes.length).toBeGreaterThan(PLAINTEXT.length);

        // ── 3. Decrypt ──────────────────────────────────────────────────
        await gotoAndWait(page, "/ui/sym/decrypt");
        await uploadFile(page, encPath!);
        await page.fill('input[placeholder="Enter key ID"]', keyId);
        const { text: decText, download: decDownload } = await submitAndWaitForDownload(page);
        expect(decText).toMatch(/decrypted/i);

        // ── 4. Verify roundtrip ─────────────────────────────────────────
        const decPath = await decDownload.path();
        expect(decPath).not.toBeNull();
        const recovered = fs.readFileSync(decPath!);
        expect(recovered.toString("utf-8")).toBe(PLAINTEXT);
    });

    test("AES-GCM encrypt large file then decrypt", async ({ page }) => {
        const keyId = await createSymKey(page);

        // Create a ~10KB file to test non-trivial data
        const largeContent = "A".repeat(10_000) + "\nEnd of file.\n";
        const plainFile = writeTempFile("sym-large.bin", largeContent);
        await gotoAndWait(page, "/ui/sym/encrypt");
        await uploadFile(page, plainFile);
        await page.fill('input[placeholder="Enter key ID"]', keyId);
        const { download: encDownload } = await submitAndWaitForDownload(page);
        const encPath = await encDownload.path();

        await gotoAndWait(page, "/ui/sym/decrypt");
        await uploadFile(page, encPath!);
        await page.fill('input[placeholder="Enter key ID"]', keyId);
        const { download: decDownload } = await submitAndWaitForDownload(page);

        const decPath = await decDownload.path();
        const recovered = fs.readFileSync(decPath!);
        expect(recovered.toString("utf-8")).toBe(largeContent);
    });

    test("encrypt with nonexistent key ID shows error", async ({ page }) => {
        const plainFile = writeTempFile("sym-plain-err.txt", PLAINTEXT);
        await gotoAndWait(page, "/ui/sym/encrypt");
        await uploadFile(page, plainFile);
        await page.fill('input[placeholder="Enter key ID"]', "00000000-0000-0000-0000-000000000000");
        const text = await submitAndWaitForResponse(page);
        expect(text).toMatch(/error/i);
    });

    test("decrypt with mismatched key fails", async ({ page }) => {
        const keyId1 = await createSymKey(page);
        const keyId2 = await createSymKey(page);

        // Encrypt with key1
        const plainFile = writeTempFile("sym-mismatch.txt", PLAINTEXT);
        await gotoAndWait(page, "/ui/sym/encrypt");
        await uploadFile(page, plainFile);
        await page.fill('input[placeholder="Enter key ID"]', keyId1);
        const { download: encDownload } = await submitAndWaitForDownload(page);
        const encPath = await encDownload.path();

        // Try to decrypt with key2 → should error
        await gotoAndWait(page, "/ui/sym/decrypt");
        await uploadFile(page, encPath!);
        await page.fill('input[placeholder="Enter key ID"]', keyId2);
        const decText = await submitAndWaitForResponse(page);
        expect(decText).toMatch(/error/i);
    });

    test("encrypt without key ID shows error", async ({ page }) => {
        const plainFile = writeTempFile("sym-nokey.txt", PLAINTEXT);
        await gotoAndWait(page, "/ui/sym/encrypt");
        await uploadFile(page, plainFile);
        // Do not fill key ID
        const text = await submitAndWaitForResponse(page);
        expect(text).toMatch(/missing key identifier/i);
    });

    for (const mode of SP800_38_MODES) {
        test(`${mode} encrypt then decrypt preserves plaintext`, async ({ page }) => {
            test.skip(FIPS_MODE, "non-fips only");
            const keyId = await createSymKey(page);

            const plainFile = writeTempFile(`sym-${mode}.txt`, PLAINTEXT);
            await gotoAndWait(page, "/ui/sym/encrypt");
            await uploadFile(page, plainFile);
            await page.fill('input[placeholder="Enter key ID"]', keyId);
            await selectOption(page, "sym-encrypt-algorithm", mode);
            const { text: encText, download: encDownload } = await submitAndWaitForDownload(page);
            expect(encText).toMatch(/encrypted/i);
            const encPath = await encDownload.path();
            // IV (16 bytes) for CTR/CFB/OFB; nonce (12) and tag (16) for CCM
            const overhead = mode === "AES-CCM" ? 28 : 16;
            expect(fs.readFileSync(encPath!).length).toBe(Buffer.byteLength(PLAINTEXT) + overhead);

            await gotoAndWait(page, "/ui/sym/decrypt");
            await uploadFile(page, encPath!);
            await page.fill('input[placeholder="Enter key ID"]', keyId);
            await selectOption(page, "sym-decrypt-algorithm", mode);
            const { text: decText, download: decDownload } = await submitAndWaitForDownload(page);
            expect(decText).toMatch(/decrypted/i);
            const recovered = fs.readFileSync((await decDownload.path())!);
            expect(recovered.toString("utf-8")).toBe(PLAINTEXT);
        });
    }

    test("AES-CCM with a caller nonce writes that nonce and decrypts", async ({ page }) => {
        test.skip(FIPS_MODE, "non-fips only");
        const keyId = await createSymKey(page);
        const nonceHex = "000102030405060708090a0b";

        const plainFile = writeTempFile("sym-ccm-nonce.txt", PLAINTEXT);
        await gotoAndWait(page, "/ui/sym/encrypt");
        await uploadFile(page, plainFile);
        await page.fill('input[placeholder="Enter key ID"]', keyId);
        await selectOption(page, "sym-encrypt-algorithm", "AES-CCM");
        await page.getByTestId("sym-encrypt-nonce").fill(nonceHex);
        const { text: encText, download: encDownload } = await submitAndWaitForDownload(page);
        expect(encText).toMatch(/encrypted/i);
        const encPath = await encDownload.path();
        const encBytes = fs.readFileSync(encPath!);
        // The server does not echo a caller nonce: the UI must write it at the head of the file.
        expect(encBytes.subarray(0, 12).toString("hex")).toBe(nonceHex);
        expect(encBytes.length).toBe(Buffer.byteLength(PLAINTEXT) + 28);

        await gotoAndWait(page, "/ui/sym/decrypt");
        await uploadFile(page, encPath!);
        await page.fill('input[placeholder="Enter key ID"]', keyId);
        await selectOption(page, "sym-decrypt-algorithm", "AES-CCM");
        const { download: decDownload } = await submitAndWaitForDownload(page);
        expect(fs.readFileSync((await decDownload.path())!).toString("utf-8")).toBe(PLAINTEXT);
    });

    for (const badNonce of ["zz0102030405060708090a0b", "000102030405060708090a0"]) {
        test(`AES-CCM refuses the non-hex or odd-length nonce ${badNonce}`, async ({ page }) => {
            test.skip(FIPS_MODE, "non-fips only");
            const plainFile = writeTempFile("sym-ccm-bad-nonce.txt", PLAINTEXT);
            await gotoAndWait(page, "/ui/sym/encrypt");
            await uploadFile(page, plainFile);
            await page.fill('input[placeholder="Enter key ID"]', "00000000-0000-0000-0000-000000000000");
            await selectOption(page, "sym-encrypt-algorithm", "AES-CCM");
            await page.getByTestId("sym-encrypt-nonce").fill(badNonce);
            await page.click('[data-testid="submit-btn"]');
            // Form validation stops the request: no response panel, so no encrypted file either.
            await expect(page.getByTestId("sym-encrypt-nonce")).toHaveAttribute("aria-invalid", "true");
            await expect(page.getByTestId("response-output")).toHaveCount(0);
        });
    }

    test("AES-CTR hides the nonce and AAD fields, AES-CCM shows them", async ({ page }) => {
        test.skip(FIPS_MODE, "non-fips only");
        await gotoAndWait(page, "/ui/sym/encrypt");
        await selectOption(page, "sym-encrypt-algorithm", "AES-CTR");
        await expect(page.getByTestId("sym-encrypt-nonce")).toHaveCount(0);
        await expect(page.getByTestId("sym-encrypt-aad")).toHaveCount(0);
        await selectOption(page, "sym-encrypt-algorithm", "AES-CCM");
        await expect(page.getByTestId("sym-encrypt-nonce")).toBeVisible();
        await expect(page.getByTestId("sym-encrypt-aad")).toBeVisible();

        await gotoAndWait(page, "/ui/sym/decrypt");
        await selectOption(page, "sym-decrypt-algorithm", "AES-CTR");
        await expect(page.getByTestId("sym-decrypt-aad")).toHaveCount(0);
        await selectOption(page, "sym-decrypt-algorithm", "AES-CCM");
        await expect(page.getByTestId("sym-decrypt-aad")).toBeVisible();
    });

    test("AES-CCM decrypt with mismatched key fails", async ({ page }) => {
        test.skip(FIPS_MODE, "non-fips only");
        const keyId1 = await createSymKey(page);
        const keyId2 = await createSymKey(page);

        const plainFile = writeTempFile("sym-ccm-mismatch.txt", PLAINTEXT);
        await gotoAndWait(page, "/ui/sym/encrypt");
        await uploadFile(page, plainFile);
        await page.fill('input[placeholder="Enter key ID"]', keyId1);
        await selectOption(page, "sym-encrypt-algorithm", "AES-CCM");
        const { download: encDownload } = await submitAndWaitForDownload(page);
        const encPath = await encDownload.path();

        await gotoAndWait(page, "/ui/sym/decrypt");
        await uploadFile(page, encPath!);
        await page.fill('input[placeholder="Enter key ID"]', keyId2);
        await selectOption(page, "sym-decrypt-algorithm", "AES-CCM");
        const decText = await submitAndWaitForResponse(page);
        expect(decText).toMatch(/error/i);
    });

    test("FIPS mode does not offer AES-CTR, AES-CFB, AES-OFB or AES-CCM", async ({ page }) => {
        test.skip(!FIPS_MODE, "fips only");
        for (const [path, testId] of [
            ["/ui/sym/encrypt", "sym-encrypt-algorithm"],
            ["/ui/sym/decrypt", "sym-decrypt-algorithm"],
        ]) {
            await gotoAndWait(page, path);
            await page.locator(`[data-testid="${testId}"] .ant-select-selector`).click({ force: true });
            const dropdown = page.locator(".ant-select-dropdown:not(.ant-select-dropdown-hidden)");
            // getByRole("option") only sees the 3 hidden a11y options of the virtual list: check the rendered items
            await expect(dropdown.locator('.ant-select-item-option[title="AES-GCM"]')).toBeVisible();
            for (const mode of SP800_38_MODES) {
                await expect(dropdown.locator(`.ant-select-item-option[title="${mode}"]`)).toHaveCount(0);
            }
            await page.keyboard.press("Escape");
        }
    });
});
