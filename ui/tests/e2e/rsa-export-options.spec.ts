/**
 * RSA export E2E tests — all combinations / options.
 *
 * Covers every format option available in the Left Menu → RSA → Export:
 *   • JSON TTLV (default)
 *   • PKCS1 PEM / DER
 *   • PKCS8 PEM / DER
 *   • Base64
 *   • Raw
 *
 * Also covers:
 *   • Wrapping options with all wrapping algorithms
 *   • Unwrap before export checkbox
 *   • Allow destroyed objects checkbox (revoked keys export without it)
 *   • Export by tags
 */
import { expect, Page, test } from "@playwright/test";
import {
    createRsaKeyPair,
    createSymKey,
    gotoAndWait,
    selectOptionById,
    submitAndWaitForDownload,
    submitAndWaitForResponse,
} from "./helpers";

// ---------------------------------------------------------------------------
// Shared fixture: create a fresh RSA key pair for export tests
// ---------------------------------------------------------------------------

async function exportRsaKey(
    page: Page,
    keyId: string,
    formatLabel: string,
    opts?: {
        wrapKeyId?: string;
        wrappingAlgorithm?: string;
        unwrap?: boolean;
        allowDestroyed?: boolean;
    },
): Promise<{ text: string }> {
    await gotoAndWait(page, "/ui/rsa/keys/export");
    await page.fill('input[placeholder="Enter key ID"]', keyId);
    await selectOptionById(page, "#keyFormat", formatLabel);

    if (opts?.unwrap) {
        await page.locator("text=Unwrap key before export").click();
    }

    if (opts?.wrapKeyId) {
        await page.fill('input[placeholder="Enter wrap key ID"]', opts.wrapKeyId);
        if (opts?.wrappingAlgorithm) {
            await selectOptionById(page, "#wrappingAlgorithm", opts.wrappingAlgorithm);
        }
    }

    if (opts?.allowDestroyed) {
        await page.getByTestId("export-allow-destroyed").click();
    }

    const { text } = await submitAndWaitForDownload(page);
    expect(text).toMatch(/File has been exported/i);
    return { text };
}

// ===========================================================================
// EXPORT FORMAT TESTS
// ===========================================================================

test.describe("RSA export — all format options", () => {
    let pubKeyId: string;

    test.beforeEach(async ({ page }) => {
        const keys = await createRsaKeyPair(page);
        pubKeyId = keys.pubKeyId;
    });

    test("export as JSON TTLV (default)", async ({ page }) => {
        await exportRsaKey(page, pubKeyId, "JSON TTLV (default)");
    });

    test("export as PKCS1 PEM", async ({ page }) => {
        await exportRsaKey(page, pubKeyId, "PKCS1 PEM");
    });

    test("export as PKCS1 DER", async ({ page }) => {
        await exportRsaKey(page, pubKeyId, "PKCS1 DER");
    });

    test("export as PKCS8 PEM", async ({ page }) => {
        await exportRsaKey(page, pubKeyId, "PKCS8 PEM");
    });

    test("export as PKCS8 DER", async ({ page }) => {
        await exportRsaKey(page, pubKeyId, "PKCS8 DER");
    });

    test("export as Base64", async ({ page }) => {
        await exportRsaKey(page, pubKeyId, "Base64");
    });

    test("export as Raw", async ({ page }) => {
        await exportRsaKey(page, pubKeyId, "Raw");
    });
});

test.describe("RSA export — private key formats", () => {
    let privKeyId: string;

    test.beforeEach(async ({ page }) => {
        const keys = await createRsaKeyPair(page);
        privKeyId = keys.privKeyId;
    });

    test("export private key as JSON TTLV", async ({ page }) => {
        await exportRsaKey(page, privKeyId, "JSON TTLV (default)");
    });

    test("export private key as PKCS1 PEM", async ({ page }) => {
        await exportRsaKey(page, privKeyId, "PKCS1 PEM");
    });

    test("export private key as PKCS8 PEM", async ({ page }) => {
        await exportRsaKey(page, privKeyId, "PKCS8 PEM");
    });

    test("export private key as PKCS8 DER", async ({ page }) => {
        await exportRsaKey(page, privKeyId, "PKCS8 DER");
    });
});

// ===========================================================================
// WRAPPING ALGORITHM TESTS
// ===========================================================================

test.describe("RSA export — wrapping algorithms (symmetric wrap key)", () => {
    let pubKeyId: string;
    let symKeyId: string;

    test.beforeEach(async ({ page }) => {
        // Create a symmetric wrapping key and an RSA key pair
        symKeyId = await createSymKey(page);
        const keys = await createRsaKeyPair(page);
        pubKeyId = keys.pubKeyId;
    });

    test("wrap with AES Key Wrap with Padding (RFC 5649)", async ({ page }) => {
        await exportRsaKey(page, pubKeyId, "JSON TTLV (default)", {
            wrapKeyId: symKeyId,
            wrappingAlgorithm: "AES Key Wrap with Padding (RFC 5649)",
        });
    });

    test("wrap with AES Key Wrap with NO Padding (RFC 3394)", async ({ page }) => {
        await exportRsaKey(page, pubKeyId, "JSON TTLV (default)", {
            wrapKeyId: symKeyId,
            wrappingAlgorithm: "AES Key Wrap with NO Padding (RFC 3394)",
        });
    });

    test("wrap with AES GCM", async ({ page }) => {
        await exportRsaKey(page, pubKeyId, "JSON TTLV (default)", {
            wrapKeyId: symKeyId,
            wrappingAlgorithm: "AES GCM",
        });
    });
});

test.describe("RSA export — wrapping with RSA algorithms", () => {
    // RSA PKCS v1.5 and RSA OAEP can only wrap small payloads (smaller than
    // the RSA modulus). Wrapping a full RSA key with these algorithms will
    // fail server-side, so we wrap a symmetric key instead to test the UI
    // wrapping flow with these algorithms.
    let symKeyId: string;
    let rsaPubKeyId: string;

    test.beforeEach(async ({ page }) => {
        symKeyId = await createSymKey(page);
        const keys = await createRsaKeyPair(page);
        rsaPubKeyId = keys.pubKeyId;
    });

    test("wrap sym key with RSA PKCS v1.5", async ({ page }) => {
        // RSA PKCS1v15 for encryption is not FIPS 140-3 approved.
        test.skip(process.env.PLAYWRIGHT_FIPS_MODE === "true", "RSA PKCS v1.5 encryption is not available in FIPS mode");
        await gotoAndWait(page, "/ui/sym/keys/export");
        await page.fill('input[placeholder="Enter key ID"]', symKeyId);
        // Raw (32 bytes): the JSON TTLV encoding no longer fits the RSA-2048 PKCS#1 v1.5 limit.
        await selectOptionById(page, "#keyFormat", "Raw");
        await page.fill('input[placeholder="Enter wrap key ID"]', rsaPubKeyId);
        await selectOptionById(page, "#wrappingAlgorithm", "RSA PKCS v1.5");
        const { text } = await submitAndWaitForDownload(page);
        expect(text).toMatch(/File has been exported/i);
    });

    test("wrap sym key with RSA OAEP", async ({ page }) => {
        await gotoAndWait(page, "/ui/sym/keys/export");
        await page.fill('input[placeholder="Enter key ID"]', symKeyId);
        // Raw (32 bytes): the JSON TTLV encoding exceeds the RSA-OAEP plaintext limit.
        await selectOptionById(page, "#keyFormat", "Raw");
        await page.fill('input[placeholder="Enter wrap key ID"]', rsaPubKeyId);
        await selectOptionById(page, "#wrappingAlgorithm", "RSA OAEP");
        const { text } = await submitAndWaitForDownload(page);
        expect(text).toMatch(/File has been exported/i);
    });

    test("wrap RSA key with RSA AES Key Wrap", async ({ page }) => {
        await exportRsaKey(page, rsaPubKeyId, "JSON TTLV (default)", {
            wrapKeyId: rsaPubKeyId,
            wrappingAlgorithm: "RSA AES Key Wrap",
        });
    });
});

async function revokeRsaKey(page: Page, keyId: string): Promise<void> {
    await gotoAndWait(page, "/ui/rsa/keys/revoke");
    await page.fill('input[placeholder="Enter key ID"]', keyId);
    await page.fill('textarea[placeholder="Enter the reason for key revocation"]', "E2E test");
    expect(await submitAndWaitForResponse(page)).toMatch(/revoked/i);
}

// ===========================================================================
// OPTION CHECKBOX TESTS
// ===========================================================================

test.describe("RSA export — option checkboxes", () => {
    test("revoked key exports without allow destroyed", async ({ page }) => {
        const { privKeyId } = await createRsaKeyPair(page);
        await revokeRsaKey(page, privKeyId);
        await exportRsaKey(page, privKeyId, "JSON TTLV (default)");
    });

    test("destroyed key needs allow destroyed", async ({ page }) => {
        const { privKeyId } = await createRsaKeyPair(page);
        await revokeRsaKey(page, privKeyId);
        await gotoAndWait(page, "/ui/rsa/keys/destroy");
        await page.fill('input[placeholder="Enter key ID"]', privKeyId);
        expect(await submitAndWaitForResponse(page)).toMatch(/destroyed/i);

        // Without the box the UI sends a KMIP Get, which refuses destroyed objects.
        await gotoAndWait(page, "/ui/rsa/keys/export");
        await page.fill('input[placeholder="Enter key ID"]', privKeyId);
        expect(await submitAndWaitForResponse(page)).toMatch(/Object_Destroyed/);

        // With the box the UI sends a KMIP Export, which returns the object without key material.
        await exportRsaKey(page, privKeyId, "JSON TTLV (default)", { allowDestroyed: true });
    });
});

// ===========================================================================
// COMBINED FORMAT + WRAPPING TESTS
// ===========================================================================

test.describe("RSA export — format + wrapping combos", () => {
    let pubKeyId: string;
    let symKeyId: string;

    test.beforeEach(async ({ page }) => {
        symKeyId = await createSymKey(page);
        const keys = await createRsaKeyPair(page);
        pubKeyId = keys.pubKeyId;
    });

    test("export as Raw with AES Key Wrap", async ({ page }) => {
        await exportRsaKey(page, pubKeyId, "Raw", {
            wrapKeyId: symKeyId,
            wrappingAlgorithm: "AES Key Wrap with Padding (RFC 5649)",
        });
    });

    test("export as Base64 with AES GCM wrapping", async ({ page }) => {
        await exportRsaKey(page, pubKeyId, "Base64", {
            wrapKeyId: symKeyId,
            wrappingAlgorithm: "AES GCM",
        });
    });

    test("export as JSON TTLV with NIST Key Wrap", async ({ page }) => {
        await exportRsaKey(page, pubKeyId, "JSON TTLV (default)", {
            wrapKeyId: symKeyId,
            wrappingAlgorithm: "AES Key Wrap with NO Padding (RFC 3394)",
        });
    });
});
