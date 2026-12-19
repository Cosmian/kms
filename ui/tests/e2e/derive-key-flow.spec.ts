/**
 * Derive Key flow E2E tests.
 *
 * Covers:
 *   • navigation smoke test (page renders)
 *   • PBKDF2 key derivation from an existing AES key
 *   • HKDF key derivation from an existing AES key
 *   • X25519 ECDH key agreement between two X25519 key pairs
 *   • NIST SP 800-108 (counter) form and its refusal of a database master key
 *   • a key created from the UI with the Derive Key usage can be derived from
 *
 * The PBKDF2/HKDF tests create their base key via a direct KMIP API call that sets
 * the `DeriveKey` cryptographic usage mask (0x0000_0200 = 512) required by the
 * server; the Derive Key usage test creates it from the Create Symmetric Key form.
 */
import { expect, test } from "@playwright/test";
import {
    UI_READY_TIMEOUT,
    createDerivableSymKey,
    createEcKeyPair,
    extractUuid,
    gotoAndWait,
    selectMultipleOptions,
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
