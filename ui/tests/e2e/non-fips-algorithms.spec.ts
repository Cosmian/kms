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
        await selectOption(page, "sym-encrypt-algorithm", "ARIA-GCM");
        const { text: encText, download: encDownload } = await submitAndWaitForDownload(page);
        expect(encText).toMatch(/encrypted/i);
        const encPath = await encDownload.path();
        expect(encPath).not.toBeNull();

        await gotoAndWait(page, "/ui/sym/decrypt");
        await uploadFile(page, encPath!);
        await page.fill('input[placeholder="Enter key ID"]', keyId);
        await selectOption(page, "sym-decrypt-algorithm", "ARIA-GCM");
        const { text: decText, download: decDownload } = await submitAndWaitForDownload(page);
        expect(decText).toMatch(/decrypted/i);
        const decPath = await decDownload.path();
        expect(fs.readFileSync(decPath!).toString("utf-8")).toBe(PLAINTEXT);
    });

    test("ARIA-GCM decrypt with another ARIA key fails", async ({ page }) => {
        const keyId = await createSymKeyWithAlgorithm(page, "ARIA");
        const otherKeyId = await createSymKeyWithAlgorithm(page, "ARIA");

        const plainFile = writeTempFile("aria-wrong-key.txt", PLAINTEXT);
        await gotoAndWait(page, "/ui/sym/encrypt");
        await uploadFile(page, plainFile);
        await page.fill('input[placeholder="Enter key ID"]', keyId);
        await selectOption(page, "sym-encrypt-algorithm", "ARIA-GCM");
        const { download: encDownload } = await submitAndWaitForDownload(page);
        const encPath = await encDownload.path();
        expect(encPath).not.toBeNull();

        await gotoAndWait(page, "/ui/sym/decrypt");
        await uploadFile(page, encPath!);
        await page.fill('input[placeholder="Enter key ID"]', otherKeyId);
        await selectOption(page, "sym-decrypt-algorithm", "ARIA-GCM");
        expect(await submitAndWaitForResponse(page)).toMatch(/error/i);
    });

    test("create a Brainpool P-256r1 key pair", async ({ page }) => {
        await createEcKeyPair(page, "Brainpool P-256r1");
    });
});

test.describe("Non-FIPS algorithms in FIPS builds", () => {
    test.skip(!FIPS_MODE, "FIPS builds only");

    for (const [path, testId, labels] of [
        ["/ui/sym/keys/create", "sym-algorithm-select", ["Camellia", "ARIA", "SM4"]],
        ["/ui/ec/keys/create", "ec-curve-select", ["Brainpool"]],
    ] as const) {
        test(`${testId} does not offer ${labels.join(", ")}`, async ({ page }) => {
            await gotoAndWait(page, path);
            await page.locator(`[data-testid="${testId}"] .ant-select-selector`).click({ force: true });
            // rendered items, not the hidden a11y options of the virtual list
            const options = page.locator(".ant-select-dropdown:not(.ant-select-dropdown-hidden) .ant-select-item-option");
            await expect(options.first()).toBeVisible();
            for (const label of labels) {
                await expect(options.filter({ hasText: label })).toHaveCount(0);
            }
        });
    }
});
