/**
 * Derive Key flow E2E tests.
 *
 * Covers:
 *   • navigation smoke test (page renders)
 *   • PBKDF2 key derivation from an existing AES key
 *   • HKDF key derivation from an existing AES key
 *   • X25519 ECDH key agreement between two X25519 key pairs
 *   • NIST SP 800-108 (counter) form and its refusal of a database master key
 *   • software NIST SP 800-108 counter (CMAC-AES) and feedback (HMAC) derivations,
 *     and outside FIPS mode double pipeline, ENCRYPT (ECB) and AWS Signature V4
 *   • missing derivation data and non-FIPS methods disabled in FIPS mode
 *   • a key created from the UI with the Derive Key usage can be derived from
 *
 * The PBKDF2/HKDF tests create their base key via a direct KMIP API call that sets
 * the `DeriveKey` cryptographic usage mask (0x0000_0200 = 512) required by the
 * server; the Derive Key usage test creates it from the Create Symmetric Key form.
 */
import { type Page, expect, test } from "@playwright/test";
import {
    UI_READY_TIMEOUT,
    createDerivableSymKey,
    createEcKeyPair,
    extractUuid,
    gotoAndWait,
    selectMultipleOptions,
    selectOption,
    submitAndWaitForResponse,
} from "./helpers";

/** 16-byte salt expressed as a 32-character lowercase hex string. */
const SALT_HEX = "0102030405060708090a0b0c0d0e0f10";
const FIPS_MODE = process.env.PLAYWRIGHT_FIPS_MODE === "true";

// ── Navigation smoke test ─────────────────────────────────────────────────────

test.describe("Derive Key navigation", () => {
    test("navigate to derive key page", async ({ page }) => {
        await gotoAndWait(page, "/ui/derive-key");
        await expect(page.locator('[data-testid="submit-btn"]')).toBeVisible({ timeout: UI_READY_TIMEOUT });
    });
});

// ── PBKDF2 derivation ─────────────────────────────────────────────────────────

test.describe("Derive Key – PBKDF2", () => {
    test("derive AES-256 key from existing key using PBKDF2", async ({ page }) => {
        const baseKeyId = await createDerivableSymKey();

        await gotoAndWait(page, "/ui/derive-key");

        // Key ID source is the default — fill the key ID field
        await page.fill('input[placeholder="Enter source key ID"]', baseKeyId);

        // Salt (required)
        await page.fill('input[placeholder*="0011223344556677"]', SALT_HEX);

        const text = await submitAndWaitForResponse(page);
        expect(text).toMatch(/derived key created with id/i);
    });

    test("PBKDF2 derivation with optional output ID field filled in", async ({ page }) => {
        const baseKeyId = await createDerivableSymKey();
        const desiredId = `e2e-derived-${Date.now()}`;

        await gotoAndWait(page, "/ui/derive-key");

        await page.fill('input[placeholder="Enter source key ID"]', baseKeyId);
        await page.fill('input[placeholder*="0011223344556677"]', SALT_HEX);
        await page.fill('input[placeholder*="Optional: enter desired key ID"]', desiredId);

        const text = await submitAndWaitForResponse(page);
        expect(text).toMatch(/derived key created with id/i);
    });
});

// ── HKDF derivation ───────────────────────────────────────────────────────────

test.describe("Derive Key – HKDF", () => {
    test("derive AES-256 key from existing key using HKDF", async ({ page }) => {
        const baseKeyId = await createDerivableSymKey();

        await gotoAndWait(page, "/ui/derive-key");

        await page.fill('input[placeholder="Enter source key ID"]', baseKeyId);

        // Switch to HKDF
        await page.locator(".ant-radio-wrapper", { hasText: "HKDF" }).click();

        // Salt (required even for HKDF)
        await page.fill('input[placeholder*="0011223344556677"]', SALT_HEX);

        const text = await submitAndWaitForResponse(page);
        expect(text).toMatch(/derived key created with id/i);
    });
});

// ── X25519 ECDH key agreement ─────────────────────────────────────────────────

test.describe("Derive Key – X25519 ECDH", () => {
    test("agree on a shared secret from two X25519 key pairs", async ({ page }) => {
        test.skip(FIPS_MODE, "X25519 ECDH derivation is non-FIPS only");
        const alice = await createEcKeyPair(page, "X25519");
        const bob = await createEcKeyPair(page, "X25519");

        await gotoAndWait(page, "/ui/derive-key");

        // Switch to the X25519 ECDH derivation method
        await page.locator('[data-testid="derivation-method-x25519"]').click();

        await page.getByTestId("x25519-private-key-id").fill(alice.privKeyId);
        await page.getByTestId("x25519-peer-public-key-id").fill(bob.pubKeyId);

        const text = await submitAndWaitForResponse(page);
        expect(text).toMatch(/derived key created with id/i);
    });

    test("X25519 ECDH derivation with optional output ID field filled in", async ({ page }) => {
        test.skip(FIPS_MODE, "X25519 ECDH derivation is non-FIPS only");
        const alice = await createEcKeyPair(page, "X25519");
        const bob = await createEcKeyPair(page, "X25519");
        const desiredId = `e2e-derived-x25519-${Date.now()}`;

        await gotoAndWait(page, "/ui/derive-key");

        await page.locator('[data-testid="derivation-method-x25519"]').click();

        await page.getByTestId("x25519-private-key-id").fill(alice.privKeyId);
        await page.getByTestId("x25519-peer-public-key-id").fill(bob.pubKeyId);
        await page.getByTestId("x25519-derived-key-id").fill(desiredId);

        const text = await submitAndWaitForResponse(page);
        expect(text).toMatch(/derived key created with id/i);
    });
});

// ── NIST SP 800-108 counter mode (derivation inside an HSM) ───────────────────

test.describe("Derive Key – NIST SP 800-108 (HSM)", () => {
    test("the form asks for a counter and a wrapping key, and no salt", async ({ page }) => {
        await gotoAndWait(page, "/ui/derive-key");
        await page.locator('[data-testid="derivation-method-nist800-108-c"]').click();

        await expect(page.getByTestId("nist-master-key-id")).toBeVisible();
        await expect(page.getByTestId("nist-counter")).toBeVisible();
        await expect(page.getByTestId("nist-label")).toBeVisible();
        await expect(page.getByTestId("nist-wrapping-key-id")).toBeVisible();
        await expect(page.locator('input[placeholder*="0011223344556677"]')).toHaveCount(0);
    });

    test("a master key stored in the database is refused by the server", async ({ page }) => {
        // There is no HSM in the UI CI: this proves the request reaches the server with the method.
        const baseKeyId = await createDerivableSymKey();
        await gotoAndWait(page, "/ui/derive-key");
        await page.locator('[data-testid="derivation-method-nist800-108-c"]').click();

        await page.getByTestId("nist-master-key-id").fill(baseKeyId);
        await page.getByTestId("nist-counter").fill("42");
        await page.getByTestId("nist-label").fill("payments");
        await page.getByTestId("nist-wrapping-key-id").fill("hsm::softhsm2::0::kek-s");

        const text = await submitAndWaitForResponse(page);
        expect(text).toMatch(/only supported for HSM base keys/i);
    });

    test("a label longer than 64 bytes is refused by the form", async ({ page }) => {
        await gotoAndWait(page, "/ui/derive-key");
        await page.locator('[data-testid="derivation-method-nist800-108-c"]').click();

        await page.getByTestId("nist-master-key-id").fill("hsm::softhsm2::0::mk");
        await page.getByTestId("nist-counter").fill("1");
        await page.getByTestId("nist-label").fill("x".repeat(65));
        await page.getByTestId("nist-wrapping-key-id").fill("hsm::softhsm2::0::kek-s");
        await page.click('[data-testid="submit-btn"]');

        await expect(page.locator(".ant-form-item-has-error")).toHaveCount(1);
        await expect(page.locator('[data-testid="response-output"]')).toHaveCount(0);
    });
});

// ── Software derivations from the Derivation Data ─────────────────────────────

/** `label || 0x00 || context`, hex. */
const NIST_DATA_HEX = "6c6162656c00636f6e74657874";

test.describe("Derive Key – software NIST SP 800-108, ENCRYPT, AWS Signature V4", () => {
    const deriveFrom = async (page: Page, method: string, data: string, usageMask?: number) => {
        const baseKeyId = await createDerivableSymKey(usageMask);
        await gotoAndWait(page, "/ui/derive-key");
        await page.getByTestId(method).click();
        await page.fill('input[placeholder="Enter source key ID"]', baseKeyId);
        await page.getByTestId("derivation-data-input").fill(data);
    };

    test("NIST SP 800-108 counter mode with CMAC-AES from a database AES key", async ({ page }) => {
        await deriveFrom(page, "derivation-method-nist800-108-c-software", NIST_DATA_HEX);
        // A database key: no counter, label or wrapping key, and no salt
        await expect(page.getByTestId("nist-counter")).toHaveCount(0);
        await expect(page.getByTestId("salt-input")).toHaveCount(0);
        await selectOption(page, "prf-select", "CMAC-AES");

        const text = await submitAndWaitForResponse(page);
        expect(text).toMatch(/derived key created with id/i);
    });

    test("NIST SP 800-108 feedback mode with HMAC-SHA-256 and a 32-byte IV", async ({ page }) => {
        await deriveFrom(page, "derivation-method-nist800-108-f", NIST_DATA_HEX);
        await page.getByTestId("iv-input").fill("ab".repeat(32));

        const text = await submitAndWaitForResponse(page);
        expect(text).toMatch(/derived key created with id/i);
    });

    test("NIST SP 800-108 double pipeline mode", async ({ page }) => {
        test.skip(FIPS_MODE, "NIST800-108-DPI is non-FIPS only");
        await deriveFrom(page, "derivation-method-nist800-108-dpi", NIST_DATA_HEX);

        const text = await submitAndWaitForResponse(page);
        expect(text).toMatch(/derived key created with id/i);
    });

    test("ENCRYPT in ECB mode of two AES blocks", async ({ page }) => {
        test.skip(FIPS_MODE, "ENCRYPT derivation is non-FIPS only");
        // ENCRYPT encrypts under the base key: it needs the Encrypt usage (4) besides DeriveKey (512)
        await deriveFrom(page, "derivation-method-encrypt", "00112233445566778899aabbccddeeff".repeat(2), 516);
        await selectOption(page, "block-cipher-mode-select", "ECB");
        await expect(page.getByTestId("iv-input")).toHaveCount(0);

        const text = await submitAndWaitForResponse(page);
        expect(text).toMatch(/derived key created with id/i);
    });

    test("AWS Signature V4 signing key of Date/Region/Service", async ({ page }) => {
        test.skip(FIPS_MODE, "AWS Signature V4 derivation is non-FIPS only");
        // "20120215/us-east-1/iam" in hex
        await deriveFrom(page, "derivation-method-aws-sigv4", "32303132303231352f75732d656173742d312f69616d");

        const text = await submitAndWaitForResponse(page);
        expect(text).toMatch(/derived key created with id/i);
    });

    test("a software derivation without derivation data is refused by the form", async ({ page }) => {
        await deriveFrom(page, "derivation-method-nist800-108-c-software", "");
        await page.click('[data-testid="submit-btn"]');

        await expect(page.locator(".ant-form-item-explain-error")).toHaveText(/please enter the derivation data/i);
        await expect(page.locator('[data-testid="response-output"]')).toHaveCount(0);
    });

    test("ENCRYPT data that is not whole AES blocks is refused by the form", async ({ page }) => {
        test.skip(FIPS_MODE, "ENCRYPT derivation is non-FIPS only");
        await deriveFrom(page, "derivation-method-encrypt", "00112233445566778899aabbccddeeff00");
        await page.click('[data-testid="submit-btn"]');

        await expect(page.locator(".ant-form-item-explain-error")).toHaveText(/whole 16-byte blocks/i);
        await expect(page.locator('[data-testid="response-output"]')).toHaveCount(0);
    });

    test("the non-FIPS methods are disabled in FIPS mode", async ({ page }) => {
        test.skip(!FIPS_MODE, "FIPS mode only");
        await gotoAndWait(page, "/ui/derive-key");
        for (const method of ["nist800-108-dpi", "encrypt", "aws-sigv4"]) {
            // antd Radio puts data-testid on the <input> itself
            await expect(page.getByTestId(`derivation-method-${method}`)).toBeDisabled();
        }
        await expect(page.getByTestId("derivation-method-nist800-108-f")).toBeEnabled();
    });
});

// ── Key usage chosen in the create form ───────────────────────────────────────

test.describe("Derive Key – key created with the Derive Key usage", () => {
    test("derive from a key created in the UI with only the Derive Key usage", async ({ page }) => {
        await gotoAndWait(page, "/ui/sym/keys/create");
        await expect(page.locator(".ant-select-selection-item").first()).not.toHaveText("", { timeout: UI_READY_TIMEOUT });
        await selectMultipleOptions(page, '[data-testid="key-usage-select"]', ["Derive key"]);
        const created = await submitAndWaitForResponse(page);
        const baseKeyId = extractUuid(created);
        expect(baseKeyId).not.toBeNull();

        await gotoAndWait(page, "/ui/derive-key");
        await page.fill('input[placeholder="Enter source key ID"]', baseKeyId!);
        await page.fill('input[placeholder*="0011223344556677"]', SALT_HEX);

        // Without the usage on the key the server would refuse the derivation
        const text = await submitAndWaitForResponse(page);
        expect(text).toMatch(/derived key created with id/i);
    });
});
