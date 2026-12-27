/**
 * Non-FIPS algorithms (issue #1859): Camellia / ARIA / SM4 symmetric keys,
 * ARIA-GCM server-side encryption, and Brainpool EC key pairs.
 *
 * Equivalent CLI:
 *   ckms sym keys create -a camellia
 *   ckms sym encrypt -k <id> -e aria-gcm plain.txt
 *   ckms ec keys create --curve brainpool-p256r1
 */
import { expect, test } from "@playwright/test";
import * as fs from "fs";
import {
    createEcKeyPair,
    extractUuid,
    gotoAndWait,
    selectOption,
    submitAndWaitForDownload,
    submitAndWaitForResponse,
    uploadFile,
    writeTempFile,
} from "./helpers";

const FIPS_MODE = process.env.PLAYWRIGHT_FIPS_MODE === "true";
const PLAINTEXT = "Hello Cosmian KMS – ARIA-GCM roundtrip!";

async function createSymKeyWithAlgorithm(page: import("@playwright/test").Page, label: string): Promise<string> {
    await gotoAndWait(page, "/ui/sym/keys/create");
    await selectOption(page, "sym-algorithm-select", label);
    const text = await submitAndWaitForResponse(page);
    expect(text).toMatch(/has been created/i);
    const id = extractUuid(text);
    expect(id).not.toBeNull();
    return id!;
}

test.describe("Non-FIPS algorithms", () => {
    test.skip(FIPS_MODE, "Camellia, ARIA, SM4 and Brainpool are not available in FIPS mode");

    test("create a Camellia key", async ({ page }) => {
        await createSymKeyWithAlgorithm(page, "Camellia");
    });

    test("SM4 key length is fixed to 128 bits", async ({ page }) => {
        await gotoAndWait(page, "/ui/sym/keys/create");
        await selectOption(page, "sym-algorithm-select", "SM4");
        await expect(page.locator("#numberOfBits")).toHaveValue("128");
        await expect(page.locator("#numberOfBits")).toBeDisabled();
    });

    test("ARIA-GCM encrypt then decrypt preserves plaintext", async ({ page }) => {
        const keyId = await createSymKeyWithAlgorithm(page, "ARIA");

        const plainFile = writeTempFile("aria-plain.txt", PLAINTEXT);
        await gotoAndWait(page, "/ui/sym/encrypt");
        await uploadFile(page, plainFile);
        await page.fill('input[placeholder="Enter key ID"]', keyId);
        await selectOption(page, "sym-encrypt-algorithm-select", "ARIA-GCM");
        const { text: encText, download: encDownload } = await submitAndWaitForDownload(page);
        expect(encText).toMatch(/encrypted/i);
        const encPath = await encDownload.path();
        expect(encPath).not.toBeNull();

        await gotoAndWait(page, "/ui/sym/decrypt");
        await uploadFile(page, encPath!);
        await page.fill('input[placeholder="Enter key ID"]', keyId);
        await selectOption(page, "sym-decrypt-algorithm-select", "ARIA-GCM");
        const { text: decText, download: decDownload } = await submitAndWaitForDownload(page);
        expect(decText).toMatch(/decrypted/i);
        const decPath = await decDownload.path();
        expect(fs.readFileSync(decPath!).toString("utf-8")).toBe(PLAINTEXT);
    });

    test("create a Brainpool P-256r1 key pair", async ({ page }) => {
        await createEcKeyPair(page, "Brainpool P-256r1");
    });
});
