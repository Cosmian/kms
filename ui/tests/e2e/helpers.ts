/// <reference types="node" />

import { Download, expect, Locator, Page } from "@playwright/test";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

/** Timeout (ms) used when waiting for the UI to finish loading WASM/React data. */
export const UI_READY_TIMEOUT = 15_000;
const UI_RESPONSE_TIMEOUT = 60_000;

/** Type `value` in the tags-mode select `#id` and validate it with Enter. */
export async function addTag(page: Page, id: string, value: string): Promise<void> {
    await page.locator(id).click();
    await page.keyboard.type(value);
    await page.keyboard.press("Enter");
    await expect(page.getByText(value, { exact: true }).last()).toBeVisible({ timeout: UI_READY_TIMEOUT });
}

/** Extract the numeric count from a locate response string like "5 Object(s) located." */
export function extractCount(text: string): number {
    const countMatch = text.match(/(\d+)\s*object/i);
    expect(countMatch).not.toBeNull();
    return Number.parseInt(countMatch![1], 10);
}

/** Extract the first UUID (v4 / v1) from an arbitrary text string. */
export function extractUuid(text: string): string | null {
    const m = text.match(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i);
    return m ? m[0] : null;
}

/**
 * Extract the key identifier that follows a labelled field in a server response string.
 *
 * Captures the full identifier including optional suffixes like `_pk` for public keys.
 * Example: `extractUuidAfterLabel(text, "Public key Id")` returns `"abc-...-123_pk"`.
 */
export function extractUuidAfterLabel(text: string, label: string): string | null {
    const pattern = new RegExp(label + ":\\s*([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:_[a-z]+)?)", "i");
    const m = text.match(pattern);
    return m ? m[1] : null;
}

/**
 * Extract *all* UUIDs (v4 / v1) from an arbitrary text string.
 * Returns an empty array when no UUID is found.
 */
export function extractAllUuids(text: string): string[] {
    return text.match(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi) ?? [];
}

/**
 * Navigate after the document and application scripts are ready.
 *
 * The KMS UI may retain requests while React effects populate controls, so
 * `networkidle` is not a valid readiness signal. Callers wait for the
 * specific interactive element they need before acting.
 */
export async function gotoAndWait(page: Page, path: string): Promise<void> {
    await page.goto(path, { waitUntil: "domcontentloaded" });
}

/**
 * Navigate to `path` and wait for `ready` to become visible, reloading up to
 * `attempts` times when it does not.
 *
 * The SPA shows no form when its bootstrap requests (`/ui/auth_method`,
 * QueryServerInformation) fail transiently, which happens when several
 * workers share a single KMS server. A fresh navigation recovers; waiting
 * longer on the same page does not.
 */
async function gotoUntilVisible(page: Page, path: string, ready: Locator, attempts = 3): Promise<void> {
    for (let attempt = 1; ; attempt++) {
        await gotoAndWait(page, path);
        try {
            await ready.first().waitFor({ state: "visible", timeout: UI_READY_TIMEOUT });
            return;
        } catch (error) {
            if (attempt >= attempts) throw error;
            await page.waitForTimeout(1_000);
        }
    }
}

/**
 * Click the `[data-testid="submit-btn"]` button and wait for the
 * `[data-testid="response-output"]` panel to appear.
 *
 * Returns the text content of the response panel.
 */
export async function submitAndWaitForResponse(page: Page, timeoutMs: number = UI_RESPONSE_TIMEOUT): Promise<string> {
    await page.click('[data-testid="submit-btn"]');
    const responseEl = page.locator('[data-testid="response-output"]');
    await responseEl.waitFor({ state: "visible", timeout: timeoutMs });
    return (await responseEl.textContent()) ?? "";
}

/**
 * Like `submitAndWaitForResponse` but additionally intercepts the file
 * download that operations such as Export / Encrypt trigger via a synthetic
 * `<a download>` click.
 */
export async function submitAndWaitForDownload(
    page: Page,
    timeoutMs: number = UI_RESPONSE_TIMEOUT,
): Promise<{ text: string; download: Download }> {
    const [download] = await Promise.all([page.waitForEvent("download", { timeout: timeoutMs }), page.click('[data-testid="submit-btn"]')]);
    const responseEl = page.locator('[data-testid="response-output"]');
    await responseEl.waitFor({ state: "visible", timeout: timeoutMs });
    const text = (await responseEl.textContent()) ?? "";
    return { text, download };
}

/**
 * Open the Ant Design `<Select>` with this `data-testid` and return its rendered options
 * (not the hidden a11y options of the virtual list), once the first one is visible.
 */
export async function visibleSelectOptions(page: Page, selectTestId: string): Promise<Locator> {
    await page.locator(`[data-testid="${selectTestId}"] .ant-select-selector`).click({ force: true });
    const options = page.locator(".ant-select-dropdown:not(.ant-select-dropdown-hidden) .ant-select-item-option");
    await expect(options.first()).toBeVisible();
    return options;
}

/**
 * Open an Ant Design `<Select>` identified by a `data-testid` attribute and
 * choose the option whose visible label matches `optionText`.
 *
 * Ant Design renders options inside a portal appended to `document.body`, so
 * the search is done document-wide rather than scoped to the select element.
 */
export async function selectOption(page: Page, selectTestId: string, optionText: string): Promise<void> {
    const trigger = page.locator(`[data-testid="${selectTestId}"]`);
    await trigger.scrollIntoViewIfNeeded();

    // Use a regex anchored to start/end so "SHA-1" does not accidentally match
    // "SHA-128", and "Cryptographic Algorithm" does not match a longer name.
    const escapedText = optionText.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const exactTextRe = new RegExp(`^\\s*${escapedText}\\s*$`);
    const selectionItem = page.locator(`[data-testid="${selectTestId}"] .ant-select-selection-item`);

    // Outer retry loop: if a virtual-list re-render race causes the wrong
    // adjacent option to be selected, close the dropdown and try again.
    const overallDeadline = Date.now() + 30_000;
    while (Date.now() < overallDeadline) {
        // Ant Design wraps the actual click-target in `.ant-select-selector`.
        // Use a forced click to avoid the occasional overlay/label intercept.
        const selector = trigger.locator(".ant-select-selector");
        if (await selector.count()) {
            await selector.click({ force: true });
        } else {
            await trigger.click({ force: true });
        }

        // Prefer scoping to the *currently open* dropdown. Ant Design renders
        // options in a portal and may keep multiple dropdown trees around.
        const dropdown = page.locator(".ant-select-dropdown:not(.ant-select-dropdown-hidden)");
        const classCandidates = dropdown.locator(`.ant-select-item-option`, { hasText: exactTextRe });
        const roleCandidates = dropdown.getByRole("option", { name: optionText, exact: true });
        const listHolder = dropdown.locator(".rc-virtual-list-holder").first();
        const deadline = Date.now() + 10_000;
        let clicked = false;
        // Alternate bottom / top scrolls so all items are rendered by the virtual
        // list across two positions (covers lists of any length).
        let scrolledToBottom = false;

        while (Date.now() < deadline && !clicked) {
            // Prefer AntD's visible option container (most reliable click target).
            if ((await classCandidates.count()) > 0) {
                const option = classCandidates.first();
                // Use dispatchEvent("click") rather than click({ force: true }) to
                // fire directly on the resolved DOM element without a coordinate-
                // based dispatch. This avoids the race where the virtual list
                // re-renders between bounding-box measurement and click dispatch,
                // which would otherwise cause the adjacent option to be selected.
                // Dispatching also works when the portal is outside the viewport.
                await option.dispatchEvent("click");
                clicked = true;
                break;
            }

            // Fallback: accessible role-based option.
            const count = await roleCandidates.count();
            for (let i = 0; i < count; i++) {
                const candidate = roleCandidates.nth(i);
                if (await candidate.isVisible()) {
                    await candidate.dispatchEvent("click");
                    clicked = true;
                    break;
                }
            }

            if (!clicked) {
                // Toggle virtual-list scroll position so all items are rendered.
                if ((await listHolder.count()) > 0) {
                    if (!scrolledToBottom) {
                        await listHolder.evaluate((el) => {
                            el.scrollTop = el.scrollHeight;
                        });
                        scrolledToBottom = true;
                    } else {
                        await listHolder.evaluate((el) => {
                            el.scrollTop = 0;
                        });
                        scrolledToBottom = false;
                    }
                }
                await page.waitForTimeout(100);
            }
        }

        if (!clicked) {
            throw new Error(`selectOption: option not visible: ${optionText}`);
        }

        // Verify the selection took effect with a short timeout. If the wrong
        // option was selected (virtual-list re-render race), close the dropdown
        // and retry the entire selection from the top of the outer loop.
        try {
            await expect(selectionItem).toHaveText(exactTextRe, { timeout: 2_000 });
            return; // Correct option confirmed – done.
        } catch {
            // Wrong option selected; close any open dropdown and retry.
            await page.keyboard.press("Escape");
            await page.waitForTimeout(300);
        }
    }

    // Final check after all retries – surface a meaningful assertion error.
    await expect(selectionItem).toHaveText(exactTextRe, { timeout: 5_000 });
}

/**
 * Open an Ant Design `<Select>` identified by a CSS selector (e.g. `#keyFormat`)
 * and choose the option whose visible label matches `optionText`.
 *
 * Uses the same robust retry / dispatchEvent fallback as `selectOption`, so it
 * works even when the dropdown portal renders outside the viewport in CI.
 */
export async function selectOptionById(page: Page, cssSelector: string, optionText: string): Promise<void> {
    const trigger = page.locator(cssSelector);
    await trigger.scrollIntoViewIfNeeded();

    // Use a regex anchored to start/end so "Active" does not accidentally match "PreActive".
    const escapedText = optionText.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const exactTextRe = new RegExp(`^\\s*${escapedText}\\s*$`);
    // Ant Design Form.Item places an `id` on the inner input, while `data-testid`
    // is attached to the Select wrapper. Resolve the selected label from the
    // matching wrapper for test IDs and from the input's selector for IDs.
    const selectionItem = cssSelector.includes("[data-testid=")
        ? trigger.locator(".ant-select-selection-item")
        : page.locator(`.ant-select-selector:has(${cssSelector}) .ant-select-selection-item`);

    const overallDeadline = Date.now() + 30_000;
    while (Date.now() < overallDeadline) {
        await trigger.click({ force: true });

        const dropdown = page.locator(".ant-select-dropdown:not(.ant-select-dropdown-hidden)");
        // Wait for the dropdown to open before trying to scroll the virtual list.
        await dropdown.first().waitFor({ state: "visible", timeout: 10_000 });

        const candidates = dropdown.locator(".ant-select-item-option", { hasText: exactTextRe });
        const listHolder = dropdown.locator(".rc-virtual-list-holder").first();
        const deadline = Date.now() + 10_000;
        let clicked = false;
        // Alternate between scrolling to the bottom and back to the top so that
        // all items are rendered by the virtual list across two scroll positions.
        let scrolledToBottom = false;

        while (Date.now() < deadline && !clicked) {
            if ((await candidates.count()) > 0) {
                // Use dispatchEvent("click") to fire directly on the resolved DOM
                // element, avoiding the coordinate-based dispatch race condition
                // where the virtual list re-renders between bbox measurement and
                // click, causing the adjacent option to be selected instead.
                await candidates.first().dispatchEvent("click");
                clicked = true;
                break;
            }

            // Toggle between bottom / top to cover all items in the virtual list.
            if ((await listHolder.count()) > 0) {
                if (!scrolledToBottom) {
                    await listHolder.evaluate((el) => {
                        el.scrollTop = el.scrollHeight;
                    });
                    scrolledToBottom = true;
                } else {
                    await listHolder.evaluate((el) => {
                        el.scrollTop = 0;
                    });
                    scrolledToBottom = false;
                }
            }
            await page.waitForTimeout(100);
        }

        if (!clicked) {
            throw new Error(`selectOptionById: option not visible: ${optionText}`);
        }

        // Verify the selection took effect. If the wrong option was selected
        // (virtual-list race), close the dropdown and retry.
        try {
            await expect(selectionItem).toHaveText(exactTextRe, { timeout: 2_000 });
            return;
        } catch {
            await page.keyboard.press("Escape");
            await page.waitForTimeout(300);
        }
    }

    await expect(selectionItem).toHaveText(exactTextRe, { timeout: 5_000 });
}

/**
 * Select multiple options in an Ant Design multi-select (`mode="multiple"`).
 *
 * @param cssSelector  CSS selector targeting the `<Select>` wrapper (e.g. `"#keyUsage"`).
 * @param optionLabels Array of visible label strings to select.
 */
export async function selectMultipleOptions(page: Page, cssSelector: string, optionLabels: string[]): Promise<void> {
    for (const label of optionLabels) {
        const trigger = page.locator(cssSelector);
        const selector = trigger.locator(".ant-select-selector");
        if ((await selector.count()) > 0) {
            await selector.click({ force: true });
        } else {
            await trigger.click({ force: true });
        }
        const dropdown = page.locator(".ant-select-dropdown:not(.ant-select-dropdown-hidden)");
        await dropdown.first().waitFor({ state: "visible", timeout: 10_000 });
        const escapedLabel = label.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const option = dropdown.locator(".ant-select-item-option", { hasText: new RegExp(`^\\s*${escapedLabel}\\s*$`) }).first();
        await option.waitFor({ state: "visible", timeout: 10_000 });
        // Use dispatchEvent("click") to avoid coordinate-based click races.
        await option.dispatchEvent("click");
        await page.waitForTimeout(200);
    }
}

/**
 * Create a fresh AES-256 symmetric key and return its UUID.
 *
 * Shared by sym-key, attributes, access-rights and any other test files that
 * need a key as a fixture, avoiding copy-pasted `createSymKey` functions.
 */
export async function createSymKey(page: Page): Promise<string> {
    await gotoUntilVisible(page, "/ui/sym/keys/create", page.locator(".ant-select-selection-item"));
    // The algorithm Select is populated by WASM; wait until it shows a value.
    await expect(page.locator(".ant-select-selection-item").first()).not.toHaveText("", { timeout: UI_READY_TIMEOUT });
    const text = await submitAndWaitForResponse(page);
    expect(text).toMatch(/has been created/i);
    const id = extractUuid(text);
    expect(id).not.toBeNull();
    return id!;
}

/**
 * Create a fresh AES-256 symmetric key with a specific UID and return that UID.
 *
 * The server requires rotate_name == key UID; tests that address a key by a
 * human-readable keyset name must create the key with that name as its UID.
 */
export async function createSymKeyWithId(page: Page, id: string): Promise<string> {
    await gotoUntilVisible(page, "/ui/sym/keys/create", page.locator(".ant-select-selection-item"));
    await expect(page.locator(".ant-select-selection-item").first()).not.toHaveText("", { timeout: UI_READY_TIMEOUT });
    await page.fill('input[placeholder="Enter key ID"]', id);
    const text = await submitAndWaitForResponse(page);
    expect(text).toMatch(/has been created/i);
    return id;
}

/**
 * Create a fresh Ed25519 OpenPGP key and return its UUID.
 */
export async function createPgpKey(page: Page): Promise<string> {
    await gotoUntilVisible(page, "/ui/pgp/keys/create", page.locator(".ant-select-selection-item"));
    await expect(page.locator(".ant-select-selection-item").first()).not.toHaveText("", { timeout: UI_READY_TIMEOUT });
    const text = await submitAndWaitForResponse(page);
    expect(text).toMatch(/has been created/i);
    const id = extractUuid(text);
    expect(id).not.toBeNull();
    return id!;
}

/**
 * Navigate to `path`, run optional `setup`, submit the form, and wait for the
 * response panel.  Retries once (with a fresh navigate + setup) on a transient
 * "Failed to fetch" error, which can occur when many workers share a single KMS
 * server instance.
 */
async function submitWithFetchRetry(page: Page, path: string, setup?: (page: Page) => Promise<void>): Promise<string> {
    for (let attempt = 0; attempt < 2; attempt++) {
        if (attempt > 0) {
            // Back off briefly, reload, and re-apply any form setup.
            await page.waitForTimeout(1_000);
            await gotoAndWait(page, path);
            if (setup) await setup(page);
        }
        const text = await submitAndWaitForResponse(page);
        if (!text.includes("Failed to fetch")) return text;
    }
    // Surface the error on the third attempt so assertions fail with a clear message.
    return submitAndWaitForResponse(page);
}

export async function createRsaKeyPair(page: Page): Promise<{ privKeyId: string; pubKeyId: string }> {
    await gotoAndWait(page, "/ui/rsa/keys/create");
    const text = await submitWithFetchRetry(page, "/ui/rsa/keys/create");
    expect(text).toMatch(/Key pair has been created/i);
    const privKeyId = extractUuidAfterLabel(text, "Private key Id");
    const pubKeyId = extractUuidAfterLabel(text, "Public key Id");
    expect(privKeyId).not.toBeNull();
    expect(pubKeyId).not.toBeNull();
    return { privKeyId: privKeyId!, pubKeyId: pubKeyId! };
}

/**
 * Create a fresh EC key pair and return both key IDs.
 *
 * @param page The Playwright page.
 * @param curve Visible label in the curve dropdown, e.g. "NIST P-256 (legacy)" (default) or "X25519".
 */
export async function createEcKeyPair(page: Page, curve = "NIST P-256 (legacy)"): Promise<{ privKeyId: string; pubKeyId: string }> {
    const setup = async (p: Page) => selectOption(p, "ec-curve-select", curve);
    await gotoUntilVisible(page, "/ui/ec/keys/create", page.locator('[data-testid="ec-curve-select"]'));
    await setup(page);
    const text = await submitWithFetchRetry(page, "/ui/ec/keys/create", setup);
    expect(text).toMatch(/Key pair has been created/i);
    const privKeyId = extractUuidAfterLabel(text, "Private key Id");
    const pubKeyId = extractUuidAfterLabel(text, "Public key Id");
    expect(privKeyId).not.toBeNull();
    expect(pubKeyId).not.toBeNull();
    return { privKeyId: privKeyId!, pubKeyId: pubKeyId! };
}

/**
 * Create a fresh PQC key pair and return both key IDs.
 *
 * @param algorithm Visible label in the algorithm dropdown, e.g. "ML-KEM-512".
 */
export async function createPqcKeyPair(page: Page, algorithm: string): Promise<{ privKeyId: string; pubKeyId: string }> {
    const setup = async (p: Page) => selectOption(p, "pqc-algorithm-select", algorithm);
    await gotoUntilVisible(page, "/ui/pqc/keys/create", page.locator('[data-testid="pqc-algorithm-select"]'));
    await setup(page);
    const text = await submitWithFetchRetry(page, "/ui/pqc/keys/create", setup);
    expect(text).toMatch(/Key pair has been created/i);
    const privKeyId = extractUuidAfterLabel(text, "Private key Id");
    const pubKeyId = extractUuidAfterLabel(text, "Public key Id");
    expect(privKeyId).not.toBeNull();
    expect(pubKeyId).not.toBeNull();
    return { privKeyId: privKeyId!, pubKeyId: pubKeyId! };
}

/**
 * Create a self-signed X.509 certificate by generating a new key pair in the
 * Certificate Certify form (method 4: "Generate New Keypair").
 *
 * @param algorithm Visible algorithm label matching an entry in the Key Algorithm dropdown,
 *                  e.g. "RSA 4096", "NIST P-256 (legacy)", "ML-DSA-44 (PQC)".
 * @param subjectName X.509 subject name, e.g. "CN=E2E Test,O=Cosmian".
 * @returns The certificate ID from the success message.
 */
export async function createCertificate(page: Page, algorithm: string, subjectName = "CN=E2E Test,O=Cosmian"): Promise<string> {
    await gotoAndWait(page, "/ui/certificates/certs/certify");
    // Choose method 4: Generate New Keypair (renders the algorithm dropdown)
    await page.getByText("4. Generate New Keypair").click();
    // selectOption already retries up to 30 s, so no extra wait is needed.
    await page.fill('input[placeholder="CN=John Doe,OU=Org Unit,O=Org Name,L=City,ST=State,C=US"]', subjectName);
    await selectOption(page, "cert-algorithm-select", algorithm);
    const text = await submitAndWaitForResponse(page);
    expect(text).toMatch(/certificate successfully created/i);
    const id = extractUuid(text);
    expect(id).not.toBeNull();
    return id!;
}

/**
 * Upload a file to the first `FormUploadDragger` on the page.
 *
 * Because Ant Design's `Upload` component wraps a hidden `<input type="file">`,
 * we use Playwright's `setInputFiles()` directly on the native input element.
 *
 * @param filePath Absolute path to the file to upload, or the path returned by `download.path()`.
 */
export async function uploadFile(page: Page, filePath: string): Promise<void> {
    const fileInput = page.locator('input[type="file"]').first();
    await fileInput.setInputFiles(filePath);
}

/**
 * Upload a file to the Nth `FormUploadDragger` on the page (0-based).
 */
export async function uploadFileNth(page: Page, filePath: string, nth: number): Promise<void> {
    const fileInput = page.locator('input[type="file"]').nth(nth);
    await fileInput.setInputFiles(filePath);
}

/**
 * Write content to a temporary file and return its path.
 * Useful for creating test data files to upload.
 */
export function writeTempFile(name: string, content: string | Buffer): string {
    const tmpDir = path.join(__dirname, "..", "..", "test-results");
    fs.mkdirSync(tmpDir, { recursive: true });
    const filePath = path.join(tmpDir, name);
    fs.writeFileSync(filePath, content);
    return filePath;
}

/**
 * KMS API base URL used by helpers that bypass the UI to create test fixtures.
 * Defaults to the local development KMS port; override via PLAYWRIGHT_KMS_URL env var.
 */
const KMS_API_URL =
    (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.PLAYWRIGHT_KMS_URL ?? "http://127.0.0.1:9998";

/**
 * mTLS-aware fetch for direct KMS API calls from test helpers.
 * When PLAYWRIGHT_CERT_DIR is set (CI with mTLS), uses the owner client
 * certificate and skips server cert verification via node:https.
 * Falls back to plain fetch for HTTP endpoints.
 */
const _certDir = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.PLAYWRIGHT_CERT_DIR ?? "";

/** Connection-level errors worth a single retry — mTLS handshakes can blip under concurrent CI load. */
function isTransientConnectionError(err: unknown): boolean {
    const code = (err as { code?: string } | undefined)?.code;
    return code === "ECONNRESET" || code === "EPROTO" || code === "ECONNREFUSED" || code === "ECONNABORTED";
}

async function mtlsRequest(url: string | URL | Request, init?: RequestInit): Promise<Response> {
    // Use node:https for mTLS support (cert + key + rejectUnauthorized).
    const https = await import("node:https");
    const ownerCert = fs.readFileSync(path.join(_certDir, "owner/owner.client.acme.com.crt"));
    const ownerKey = fs.readFileSync(path.join(_certDir, "owner/owner.client.acme.com.key"));
    const parsedUrl = new URL(typeof url === "string" ? url : url instanceof URL ? url.href : url.url);
    const body = init?.body ? String(init.body) : undefined;
    const headers = init?.headers as Record<string, string> | undefined;

    return new Promise<Response>((resolve, reject) => {
        const req = https.request(
            {
                hostname: parsedUrl.hostname,
                port: parsedUrl.port || 443,
                path: parsedUrl.pathname + parsedUrl.search,
                method: init?.method ?? "GET",
                headers,
                cert: ownerCert,
                key: ownerKey,
                rejectUnauthorized: false,
            },
            (res) => {
                const chunks: Buffer[] = [];
                res.on("data", (chunk: Buffer) => chunks.push(chunk));
                res.on("end", () => {
                    const bodyText = Buffer.concat(chunks).toString("utf-8");
                    resolve(
                        new Response(bodyText, {
                            status: res.statusCode ?? 500,
                            statusText: res.statusMessage ?? "",
                            headers: res.headers as Record<string, string>,
                        }),
                    );
                });
            },
        );
        req.on("error", reject);
        if (body) req.write(body);
        req.end();
    });
}

async function kmsFetch(url: string | URL | Request, init?: RequestInit): Promise<Response> {
    if (!_certDir || !KMS_API_URL.startsWith("https://")) {
        return fetch(url, init);
    }
    try {
        return await mtlsRequest(url, init);
    } catch (e) {
        if (!isTransientConnectionError(e)) throw e;
        return mtlsRequest(url, init);
    }
}

/**
 * Create an HMAC key via direct KMIP API call (bypasses the UI since there is
 * no dedicated "create HMAC key" UI page).
 *
 * @param _page  Playwright Page object (unused but kept for API consistency with other create helpers).
 * @param algorithm  KMIP CryptographicAlgorithm string, e.g. "HMACSHA256" (default) or "HMACSHA1".
 * @returns The UUID of the newly created key.
 */
export async function createHmacKey(_page: Page, algorithm = "HMACSHA256"): Promise<string> {
    const request = {
        tag: "Create",
        type: "Structure",
        value: [
            { tag: "ObjectType", type: "Enumeration", value: "SymmetricKey" },
            {
                tag: "Attributes",
                type: "Structure",
                value: [
                    { tag: "CryptographicAlgorithm", type: "Enumeration", value: algorithm },
                    { tag: "CryptographicLength", type: "Integer", value: 256 },
                    // MACGenerate (0x80=128) | MACVerify (0x100=256) = 384
                    { tag: "CryptographicUsageMask", type: "Integer", value: 384 },
                    // Activate immediately so the key is usable for crypto operations
                    { tag: "ActivationDate", type: "DateTime", value: "2024-01-01T00:00:00Z" },
                ],
            },
        ],
    };

    // Retry up to 3 times with exponential backoff to handle transient 408
    // Request Timeout responses that occur on slow Windows CI runners when the
    // debug-build KMS server's tokio reactor is temporarily saturated by
    // concurrent crypto operations from other parallel test workers.
    const maxAttempts = 3;
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        let response: Response;
        try {
            response = await kmsFetch(`${KMS_API_URL}/kmip/2_1`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(request),
            });
        } catch (err) {
            if (attempt < maxAttempts) {
                await new Promise((res) => setTimeout(res, 1000 * attempt));
                continue;
            }
            throw err;
        }
        if (response.status === 408 && attempt < maxAttempts) {
            await new Promise((res) => setTimeout(res, 1000 * attempt));
            continue;
        }
        if (!response.ok) {
            const body = await response.text();
            throw new Error(`createHmacKey: KMS request failed with status ${response.status}: ${body}`);
        }
        const json = (await response.json()) as {
            tag?: string;
            value?: Array<{ tag: string; value: unknown }>;
        };
        const idItem = json.value?.find((item) => item.tag === "UniqueIdentifier");
        if (!idItem || typeof idItem.value !== "string") {
            throw new Error(`createHmacKey: no UniqueIdentifier in response: ${JSON.stringify(json)}`);
        }
        return idItem.value;
    }
    throw new Error("createHmacKey: exhausted all retry attempts");
}

/**
 * Create an AES-256 symmetric key with the `DeriveKey` cryptographic usage
 * mask (0x0000_0200 = 512) via direct KMIP API call.
 *
 * The key is suitable as the base object for `DeriveKey` operations.
 * The UI key-creation form does not expose the DeriveKey mask, so this helper
 * bypasses the UI.
 *
 * @param usageMask  Cryptographic Usage Mask, DeriveKey (512) by default; a base key for the
 *                   ENCRYPT method also needs Encrypt (4), i.e. 516.
 * @returns The UUID of the newly created key.
 */
export async function createDerivableSymKey(usageMask = 512): Promise<string> {
    const request = {
        tag: "Create",
        type: "Structure",
        value: [
            { tag: "ObjectType", type: "Enumeration", value: "SymmetricKey" },
            {
                tag: "Attributes",
                type: "Structure",
                value: [
                    { tag: "CryptographicAlgorithm", type: "Enumeration", value: "AES" },
                    { tag: "CryptographicLength", type: "Integer", value: 256 },
                    { tag: "CryptographicUsageMask", type: "Integer", value: usageMask },
                    // DeriveKey requires an Active base key
                    { tag: "ActivationDate", type: "DateTime", value: "2024-01-01T00:00:00Z" },
                ],
            },
        ],
    };
    const response = await kmsFetch(`${KMS_API_URL}/kmip/2_1`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(request),
    });
    if (!response.ok) {
        const body = await response.text();
        throw new Error(`createDerivableSymKey: KMS request failed with status ${response.status}: ${body}`);
    }
    const json = (await response.json()) as {
        tag?: string;
        value?: Array<{ tag: string; value: unknown }>;
    };
    const idItem = json.value?.find((item) => item.tag === "UniqueIdentifier");
    if (!idItem || typeof idItem.value !== "string") {
        throw new Error(`createDerivableSymKey: no UniqueIdentifier in response: ${JSON.stringify(json)}`);
    }
    return idItem.value;
}
