/**
 * Login-page auth-method matrix — Playwright E2E tests.
 *
 * These tests verify that `LoginPage` renders the correct UI for every
 * combination of authentication methods that the KMS server can report.
 * They work by intercepting `GET /ui/auth_method` (and `GET /ui/whoami`)
 * so they run against the Vite dev/preview server with NO live KMS required.
 *
 * Combinations tested (8 standard + 1 OPA-config scenario):
 *   1. ["AUTH_VERIFIER"]               — username/password form, no secondary
 *   2. ["JWT"]                         — OIDC button, no secondary
 *   3. ["CERT"]                        — certificate button, no secondary
 *   4. ["JWT", "AUTH_VERIFIER"]        — OIDC primary, AUTH_VERIFIER secondary button
 *   5. ["JWT", "CERT"]                 — OIDC primary, CERT secondary button
 *   6. ["AUTH_VERIFIER", "CERT"]       — form primary, CERT secondary button (no realms)
 *   7. ["JWT", "AUTH_VERIFIER", "CERT"]— OIDC primary, secondary dropdown (2 entries)
 *   8. []  (no auth)                   — no login form shown; no-auth banner in app
 *   11. OPA RBAC (opa.toml)            — ["AUTH_VERIFIER","CERT"] + 2 realms → form +
 *                                        realm selector + CERT secondary button
 *
 * Each test mocks:
 *   GET /ui/auth_method  → { auth_method: <primary>, auth_methods: [...] }
 *   GET /ui/whoami       → 401 (not authenticated, so login page is shown)
 *   GET /kmip/2_1        → ignored (not called during login page render)
 *
 * data-testid selectors (from LoginPage.tsx):
 *   auth-verifier-login-form    — the username/password form
 *   auth-verifier-username-input
 *   auth-verifier-password-input
 *   oidc-login-btn              — OIDC / JWT redirect button
 *   cert-login-btn              — client certificate probe button
 *   login-secondary-btn         — single secondary action button
 *   login-secondary-dropdown    — dropdown when ≥ 2 secondary methods
 *   no-browser-auth-notice      — shown when no browser-compatible method exists
 */

import { expect, test } from "@playwright/test";
import { UI_READY_TIMEOUT } from "./helpers";

// ── Helpers ───────────────────────────────────────────────────────────────────

type AuthMethods = Array<"JWT" | "AUTH_VERIFIER" | "CERT">;

/**
 * Mock `/ui/auth_method` to return the given ordered list of methods.
 * Also mock `/ui/whoami` to return 401 so the app shows the login page
 * (not the already-authenticated redirect).
 */
async function mockAuthMethods(page: import("@playwright/test").Page, methods: AuthMethods) {
    const primary = methods[0] ?? "None";
    await page.route("**/ui/auth_method", (route) =>
        route.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify({ auth_method: primary, auth_methods: methods, auth_verifier_realms: [] }),
        }),
    );
    // 401 so the bootstrap code doesn't consider the user already logged in.
    await page.route("**/ui/whoami", (route) => route.fulfill({ status: 401, body: "Unauthorized" }));
    // Silence fire-and-forget bootstrap calls.
    await page.route("**/kmip/2_1", (route) => route.fulfill({ status: 401, body: "" }));
    await page.route("**/version", (route) => route.fulfill({ status: 200, body: '"5.x.0"' }));
    // 401 on cert probe so auto-cert-login doesn't fire.
    await page.route("**/access/create", (route) => route.fulfill({ status: 401, body: "Unauthorized" }));
    await page.route("**/access/privileged", (route) => route.fulfill({ status: 401, body: "Unauthorized" }));
}

/** Navigate to /ui/login and wait until the login card is visible. */
async function gotoLogin(page: import("@playwright/test").Page) {
    await page.goto("/ui/login");
    // Wait for React to mount and for the auth-method fetch to complete.
    // We wait for any of the login-form elements to appear (mocked auth method
    // determines which one) rather than a generic selector.
    await page.waitForFunction(
        () => {
            const sel =
                "[data-testid='auth-verifier-login-form'],[data-testid='oidc-login-btn'],[data-testid='cert-login-btn'],[data-testid='no-browser-auth-notice']";
            return document.querySelector(sel) !== null;
        },
        { timeout: 15_000 },
    );
}

// ── Matrix tests ──────────────────────────────────────────────────────────────

// These tests mock GET /ui/auth_method and related auth bootstrap endpoints at
// the browser level. They are login-page rendering tests that require the UI to
// be built WITHOUT VITE_DEV_MODE=true.
//
// In CI the UI is always built with VITE_DEV_MODE=true, which makes
// fetchAuthMethods() return [] immediately without making a network call.
// In that mode the login page is never rendered, so these mocks are ineffective.
//
// The tests are skipped by default (not enabled via PLAYWRIGHT_AUTH_MATRIX_TESTS).
// To run them locally:
//   PLAYWRIGHT_AUTH_MATRIX_TESTS=true CI=true pnpm run test:e2e --grep "Login page auth-method matrix"
// against a Vite preview built WITHOUT VITE_DEV_MODE=true.

const authMatrixEnabled = typeof process !== "undefined" && process.env?.PLAYWRIGHT_AUTH_MATRIX_TESTS === "true";

test.describe("Login page auth-method matrix", () => {
    test.skip(!authMatrixEnabled, "Opt-in tests: set PLAYWRIGHT_AUTH_MATRIX_TESTS=true when running against a non-dev-mode Vite preview");
    // ── 1. AUTH_VERIFIER only ─────────────────────────────────────────────────
    test('["AUTH_VERIFIER"] — shows username/password form, no secondary', async ({ page }) => {
        await mockAuthMethods(page, ["AUTH_VERIFIER"]);
        await gotoLogin(page);

        await expect(page.getByTestId("auth-verifier-login-form")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(page.getByTestId("auth-verifier-username-input")).toBeVisible();
        await expect(page.getByTestId("auth-verifier-password-input")).toBeVisible();
        await expect(page.getByTestId("oidc-login-btn")).not.toBeVisible();
        await expect(page.getByTestId("cert-login-btn")).not.toBeVisible();
        await expect(page.getByTestId("login-secondary-btn")).not.toBeVisible();
        await expect(page.getByTestId("login-secondary-dropdown")).not.toBeVisible();
    });

    // ── 2. JWT only ───────────────────────────────────────────────────────────
    test('["JWT"] — shows OIDC redirect button, no secondary', async ({ page }) => {
        await mockAuthMethods(page, ["JWT"]);
        await gotoLogin(page);

        await expect(page.getByTestId("oidc-login-btn")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(page.getByTestId("auth-verifier-login-form")).not.toBeVisible();
        await expect(page.getByTestId("cert-login-btn")).not.toBeVisible();
        await expect(page.getByTestId("login-secondary-btn")).not.toBeVisible();
        await expect(page.getByTestId("login-secondary-dropdown")).not.toBeVisible();
    });

    // ── 3. CERT only ──────────────────────────────────────────────────────────
    test('["CERT"] — shows certificate button, no secondary', async ({ page }) => {
        await mockAuthMethods(page, ["CERT"]);
        await gotoLogin(page);

        await expect(page.getByTestId("cert-login-btn")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(page.getByTestId("oidc-login-btn")).not.toBeVisible();
        await expect(page.getByTestId("auth-verifier-login-form")).not.toBeVisible();
        await expect(page.getByTestId("login-secondary-btn")).not.toBeVisible();
        await expect(page.getByTestId("login-secondary-dropdown")).not.toBeVisible();
    });

    // ── 4. JWT + AUTH_VERIFIER ────────────────────────────────────────────────
    test('["JWT", "AUTH_VERIFIER"] — OIDC primary, AUTH_VERIFIER secondary button', async ({ page }) => {
        await mockAuthMethods(page, ["JWT", "AUTH_VERIFIER"]);
        await gotoLogin(page);

        await expect(page.getByTestId("oidc-login-btn")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(page.getByTestId("auth-verifier-login-form")).not.toBeVisible();
        await expect(page.getByTestId("cert-login-btn")).not.toBeVisible();

        // Single secondary: a plain button labelled with the method name
        const secondary = page.getByTestId("login-secondary-btn");
        await expect(secondary).toBeVisible();
        await expect(secondary).toContainText(/auth.*verifier|username.*password|sign.*in/i);
        await expect(page.getByTestId("login-secondary-dropdown")).not.toBeVisible();
    });

    // ── 5. JWT + CERT ─────────────────────────────────────────────────────────
    test('["JWT", "CERT"] — OIDC primary, CERT secondary button', async ({ page }) => {
        await mockAuthMethods(page, ["JWT", "CERT"]);
        await gotoLogin(page);

        await expect(page.getByTestId("oidc-login-btn")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(page.getByTestId("cert-login-btn")).not.toBeVisible();
        await expect(page.getByTestId("auth-verifier-login-form")).not.toBeVisible();

        const secondary = page.getByTestId("login-secondary-btn");
        await expect(secondary).toBeVisible();
        await expect(secondary).toContainText(/certificate|cert/i);
        await expect(page.getByTestId("login-secondary-dropdown")).not.toBeVisible();
    });

    // ── 6. AUTH_VERIFIER + CERT ───────────────────────────────────────────────
    test('["AUTH_VERIFIER", "CERT"] — form primary, CERT secondary button', async ({ page }) => {
        await mockAuthMethods(page, ["AUTH_VERIFIER", "CERT"]);
        await gotoLogin(page);

        await expect(page.getByTestId("auth-verifier-login-form")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(page.getByTestId("oidc-login-btn")).not.toBeVisible();
        await expect(page.getByTestId("cert-login-btn")).not.toBeVisible();

        const secondary = page.getByTestId("login-secondary-btn");
        await expect(secondary).toBeVisible();
        await expect(secondary).toContainText(/certificate|cert/i);
        await expect(page.getByTestId("login-secondary-dropdown")).not.toBeVisible();
    });

    // ── 7. JWT + AUTH_VERIFIER + CERT ─────────────────────────────────────────
    test('["JWT", "AUTH_VERIFIER", "CERT"] — OIDC primary, secondary dropdown with 2 entries', async ({ page }) => {
        await mockAuthMethods(page, ["JWT", "AUTH_VERIFIER", "CERT"]);
        await gotoLogin(page);

        await expect(page.getByTestId("oidc-login-btn")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(page.getByTestId("auth-verifier-login-form")).not.toBeVisible();
        await expect(page.getByTestId("cert-login-btn")).not.toBeVisible();

        // Two secondaries → dropdown control instead of a single button
        await expect(page.getByTestId("login-secondary-dropdown")).toBeVisible();
        await expect(page.getByTestId("login-secondary-btn")).not.toBeVisible();
    });

    // ── 8. No auth methods ────────────────────────────────────────────────────
    test("[] (no methods) — main layout shown directly, authentication disabled notice visible", async ({ page }) => {
        await mockAuthMethods(page, []);
        // Silence sidebar requests that MainLayout fires once authenticated.
        await page.route("**/access/create", (route) => route.fulfill({ status: 200, body: '{"has_create_permission":false}' }));
        await page.route("**/access/privileged", (route) => route.fulfill({ status: 200, body: '{"has_privileged_access":false}' }));
        await page.route("**/version", (route) => route.fulfill({ status: 200, body: '"5.x.0"' }));
        await page.route("**/ui/me", (route) => route.fulfill({ status: 200, body: '"default_user"' }));

        // When auth_methods = [], App shows the main layout immediately
        // (route guard is false) and /login redirects to /locate.
        await page.goto("/ui/login");
        await page.waitForURL(/\/ui\/locate/, { timeout: UI_READY_TIMEOUT });

        // MainLayout renders the "authentication disabled" banner (i18n key authDisabledTitle).
        await expect(page.getByText(/Authentication is disabled on this KMS server/i)).toBeVisible({ timeout: UI_READY_TIMEOUT });

        await expect(page.getByTestId("auth-verifier-login-form")).not.toBeVisible();
        await expect(page.getByTestId("oidc-login-btn")).not.toBeVisible();
        await expect(page.getByTestId("cert-login-btn")).not.toBeVisible();
    });

    // ── 9. Switching methods via secondary button ─────────────────────────────
    test("clicking secondary CERT button immediately fires the cert probe and navigates on success", async ({ page }) => {
        await mockAuthMethods(page, ["AUTH_VERIFIER", "CERT"]);
        // Probe: 200 means a valid client cert was presented → user is authenticated.
        await page.route("**/access/create", (route) => route.fulfill({ status: 200, body: '{"has_create_permission":false}' }));
        // Silence MainLayout bootstrap calls after cert auth succeeds.
        await page.route("**/access/privileged", (route) => route.fulfill({ status: 200, body: '{"has_privileged_access":false}' }));
        await page.route("**/version", (route) => route.fulfill({ status: 200, body: '"5.x.0"' }));
        await page.route("**/ui/me", (route) => route.fulfill({ status: 200, body: '"cert_user"' }));
        await gotoLogin(page);

        // Initially: AUTH_VERIFIER form is shown
        await expect(page.getByTestId("auth-verifier-login-form")).toBeVisible({ timeout: UI_READY_TIMEOUT });

        // Click the secondary "Client certificate" button.
        // `selectMethod("CERT")` fires handleAccessKms() immediately — it does NOT
        // change the visible form first; it probes /access/create and, on success,
        // calls onCertAuthenticated() which triggers App.tsx to show the main layout.
        await page.getByTestId("login-secondary-btn").click();

        // After a successful cert probe the app navigates to the main authenticated layout.
        await page.waitForURL(/\/ui\/locate/, { timeout: UI_READY_TIMEOUT });
        await expect(page.getByTestId("auth-verifier-login-form")).not.toBeVisible();
    });

    // ── 10. /ui/auth_method returns auth_methods order is preserved ───────────
    test("GET /ui/auth_method — auth_methods array is returned in configured order", async ({ request, baseURL }) => {
        // Validate the endpoint contract (does NOT mock: verifies the dev server
        // responds with the expected JSON shape for whatever is configured).
        const resp = await request.get(`${baseURL}/ui/auth_method`);
        expect(resp.ok()).toBe(true);
        const body = await resp.json();
        expect(body).toHaveProperty("auth_method");
        expect(body).toHaveProperty("auth_methods");
        expect(Array.isArray(body.auth_methods)).toBe(true);
        // The singular field must equal the first element of the array (or "None")
        const expectedPrimary = (body.auth_methods as string[])[0] ?? "None";
        expect(body.auth_method).toBe(expectedPrimary);
    });

    // ── 11. OPA RBAC config scenario (opa.toml) ───────────────────────────────
    // Mirrors the exact server response produced by opa.toml:
    //   - auth_verifier configured  → AUTH_VERIFIER in auth_methods
    //   - clients_ca_cert_file set  → CERT in auth_methods
    //   - auth_verifier_realm = ["acme.com","partner.acme.com"] → realm selector
    // Priority order: AUTH_VERIFIER (primary) → CERT (secondary single button)
    test('OPA RBAC config ["AUTH_VERIFIER","CERT"] + 2 realms — form + realm selector + CERT secondary', async ({ page }) => {
        // Mock the exact response shape that opa.toml produces at runtime.
        await page.route("**/ui/auth_method", (route) =>
            route.fulfill({
                status: 200,
                contentType: "application/json",
                body: JSON.stringify({
                    auth_method: "AUTH_VERIFIER",
                    auth_methods: ["AUTH_VERIFIER", "CERT"],
                    auth_verifier_realms: ["acme.com", "partner.acme.com"],
                }),
            }),
        );
        await page.route("**/ui/whoami", (route) => route.fulfill({ status: 401, body: "Unauthorized" }));
        await page.route("**/kmip/2_1", (route) => route.fulfill({ status: 401, body: "" }));
        await page.route("**/version", (route) => route.fulfill({ status: 200, body: '"5.x.0"' }));
        await page.route("**/access/create", (route) => route.fulfill({ status: 401, body: "Unauthorized" }));
        await page.route("**/access/privileged", (route) => route.fulfill({ status: 401, body: "Unauthorized" }));

        await gotoLogin(page);

        // Primary: AUTH_VERIFIER form is rendered.
        await expect(page.getByTestId("auth-verifier-login-form")).toBeVisible({ timeout: UI_READY_TIMEOUT });
        await expect(page.getByTestId("auth-verifier-username-input")).toBeVisible();
        await expect(page.getByTestId("auth-verifier-password-input")).toBeVisible();

        // Realm selector appears because 2 realms are configured (> 1 → dropdown).
        await expect(page.getByTestId("auth-verifier-realm-select")).toBeVisible();

        // No OIDC button (JWT not in auth_methods).
        await expect(page.getByTestId("oidc-login-btn")).not.toBeVisible();
        // CERT button is NOT shown as primary (it is the secondary method).
        await expect(page.getByTestId("cert-login-btn")).not.toBeVisible();

        // Secondary: single alternative → plain button (not a dropdown).
        const secondary = page.getByTestId("login-secondary-btn");
        await expect(secondary).toBeVisible();
        await expect(secondary).toContainText(/certificate|cert/i);
        await expect(page.getByTestId("login-secondary-dropdown")).not.toBeVisible();
    });
});
