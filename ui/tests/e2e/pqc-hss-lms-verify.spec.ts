/**
 * HSS/LMS (NIST SP 800-208, RFC 8554) public-key import and signature verification E2E tests.
 *
 * The KMS verifies only: import the RFC 8554 Appendix F Test Case 1 public key in the
 * `hss-lms-pub` format, then verify its signature (Valid) and a tampered copy (Invalid).
 * Non-FIPS servers only: the OpenSSL FIPS provider 3.5.9 has no LMS. Windows servers link the vcpkg
 * OpenSSL, which has no LMS either: the import is refused there, so the verify tests are skipped.
 */
import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import * as fs from "fs";
import * as path from "path";
import { fileURLToPath } from "url";
import { extractUuid, gotoAndWait, selectOptionById, submitAndWaitForResponse, uploadFile, uploadFileNth, writeTempFile } from "./helpers";

const FIPS_MODE = process.env.PLAYWRIGHT_FIPS_MODE === "true";
// the Windows CI job runs the server on the same host as Playwright
const NO_LMS_OPENSSL = process.platform === "win32";
const FIXTURE = path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures", "hss-lms-rfc8554-tc1");

async function importHssLmsPublicKey(page: Page): Promise<string> {
    await gotoAndWait(page, "/ui/pqc/keys/import");
    await uploadFile(page, `${FIXTURE}.pub`);
    await selectOptionById(page, '[data-testid="key-format-select"]', "HSS/LMS public key (RFC 8554, verification only)");
    const text = await submitAndWaitForResponse(page);
    expect(text).toMatch(/imported/i);
    const keyId = extractUuid(text);
    expect(keyId).not.toBeNull();
    return keyId!;
}

async function verify(page: Page, keyId: string, signaturePath: string): Promise<string> {
    await gotoAndWait(page, "/ui/pqc/verify");
    await uploadFileNth(page, `${FIXTURE}.msg`, 0);
    await uploadFileNth(page, signaturePath, 1);
    await page.fill('input[placeholder="Enter public key ID"]', keyId);
    return submitAndWaitForResponse(page);
}

test.describe("HSS/LMS import → verify", () => {
    test.skip(FIPS_MODE, "HSS/LMS verification is available in non-FIPS builds only");

    test("RFC 8554 Test Case 1 signature is Valid", async ({ page }) => {
        test.skip(NO_LMS_OPENSSL, "the vcpkg OpenSSL of Windows builds has no LMS");
        const keyId = await importHssLmsPublicKey(page);
        const text = await verify(page, keyId, `${FIXTURE}.sig`);
        expect(text).toMatch(/valid/i);
        expect(text.toLowerCase()).not.toContain("invalid");
    });

    test("a signature with one flipped bit is Invalid", async ({ page }) => {
        test.skip(NO_LMS_OPENSSL, "the vcpkg OpenSSL of Windows builds has no LMS");
        const keyId = await importHssLmsPublicKey(page);
        const signature = fs.readFileSync(`${FIXTURE}.sig`);
        signature[100] ^= 1;
        const tampered = writeTempFile("hss-lms-tampered.sig", signature);
        const text = await verify(page, keyId, tampered);
        expect(text).toMatch(/invalid/i);
    });

    test("a file that is not an HSS/LMS public key is refused", async ({ page }) => {
        await gotoAndWait(page, "/ui/pqc/keys/import");
        await uploadFile(page, `${FIXTURE}.msg`);
        await selectOptionById(page, '[data-testid="key-format-select"]', "HSS/LMS public key (RFC 8554, verification only)");
        const text = await submitAndWaitForResponse(page);
        expect(text).toMatch(/HSS\/LMS public key|error/i);
        expect(text).not.toMatch(/imported object id/i);
    });
});
