/**
 * PQC KEM-DEM encrypt/decrypt E2E tests (the Web UI side of `ckms pqc encrypt` / `ckms pqc decrypt`).
 *
 *   create KEM key pair → PQC Encrypt (KMS encapsulation + AES-256-GCM in the browser)
 *   → PQC Decrypt (KMS decapsulation + AES-256-GCM in the browser) → same bytes
 *
 * Byte-level compatibility with `ckms` is pinned by shared vectors in
 * `tests/unit/kem-dem.test.ts` and `crate/crypto/src/crypto/pqc/kem_dem.rs`.
 */
import { expect, type Page, test } from "@playwright/test";
import * as fs from "fs";
import { createPqcKeyPair, gotoAndWait, submitAndWaitForDownload, submitAndWaitForResponse, uploadFile, writeTempFile } from "./helpers";

const PLAINTEXT = "Hello Cosmian KMS – PQC KEM-DEM E2E roundtrip!";

/** Encrypt a temp file under `pubKeyId` and return the downloaded `.enc` path. */
async function pqcEncrypt(page: Page, pubKeyId: string, name: string): Promise<string> {
    await gotoAndWait(page, "/ui/pqc/encrypt");
    await uploadFile(page, writeTempFile(name, PLAINTEXT));
    await page.locator('[data-testid="pqc-encrypt-key-id"]').fill(pubKeyId);
    const { text, download } = await submitAndWaitForDownload(page);
    expect(text).toMatch(/encrypted/i);
    expect(download.suggestedFilename()).toBe(`${name}.enc`);
    const encPath = await download.path();
    const encBytes = fs.readFileSync(encPath!);
    expect(encBytes[0]).toBe(1);
    expect(encBytes.toString("utf-8")).not.toContain(PLAINTEXT);
    return encPath!;
}

test.describe("PQC KEM encrypt → decrypt roundtrip", () => {
    for (const algorithm of ["ML-KEM-768", "X25519MLKEM768"]) {
        test(`encrypt then decrypt with ${algorithm}`, async ({ page }) => {
            const { privKeyId, pubKeyId } = await createPqcKeyPair(page, algorithm);
            const encPath = await pqcEncrypt(page, pubKeyId, `pqc-kem-dem-${algorithm}.txt`);

            await gotoAndWait(page, "/ui/pqc/decrypt");
            await uploadFile(page, encPath);
            await page.locator('[data-testid="pqc-decrypt-key-id"]').fill(privKeyId);
            const { text, download } = await submitAndWaitForDownload(page);
            expect(text).toMatch(/decrypted/i);
            expect(fs.readFileSync((await download.path())!).toString("utf-8")).toBe(PLAINTEXT);
        });
    }

    test("decrypt with another key pair's private key fails", async ({ page }) => {
        const { pubKeyId } = await createPqcKeyPair(page, "ML-KEM-768");
        const { privKeyId: otherPrivKeyId } = await createPqcKeyPair(page, "ML-KEM-768");
        const encPath = await pqcEncrypt(page, pubKeyId, "pqc-kem-dem-mismatch.txt");

        await gotoAndWait(page, "/ui/pqc/decrypt");
        await uploadFile(page, encPath);
        await page.locator('[data-testid="pqc-decrypt-key-id"]').fill(otherPrivKeyId);
        const text = await submitAndWaitForResponse(page);
        expect(text).toMatch(/wrong private key or altered data/i);
    });

    test("encrypt without key ID shows an error", async ({ page }) => {
        await gotoAndWait(page, "/ui/pqc/encrypt");
        await uploadFile(page, writeTempFile("pqc-kem-dem-nokey.txt", PLAINTEXT));
        const text = await submitAndWaitForResponse(page);
        expect(text).toMatch(/missing key identifier/i);
    });

    test("decrypt of a file that is not a KEM-DEM file shows an error", async ({ page }) => {
        const { privKeyId } = await createPqcKeyPair(page, "ML-KEM-768");
        await gotoAndWait(page, "/ui/pqc/decrypt");
        await uploadFile(page, writeTempFile("pqc-kem-dem-plain.txt", PLAINTEXT));
        await page.locator('[data-testid="pqc-decrypt-key-id"]').fill(privKeyId);
        const text = await submitAndWaitForResponse(page);
        expect(text).toMatch(/not a PQC KEM-DEM encrypted file/i);
    });
});
