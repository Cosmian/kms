/**
 * CMS (RFC 5652) E2E round trips through Certificates > CMS, equivalent to:
 *   ckms cms sign --key-id <priv_id> --in data.txt --out data.txt.p7s [--detached] [--hash-algorithm SHA-512]
 *   ckms cms verify --cms data.txt.p7s [--in data.txt] --ca-certificate-id <cert_id>
 *   ckms cms envelope --recipient-cert-id <cert_id> --in data.txt --out data.txt.p7m
 *   ckms cms open --key-id <priv_id> --in data.txt.p7m --out data.txt
 */
import { Download, expect, Locator, Page, test } from "@playwright/test";
import * as fs from "fs";
import { createRsaKeyPair, gotoAndWait, selectOption, submitAndWaitForResponse, writeTempFile } from "./helpers";

const CONTENT = "Hello Cosmian KMS – CMS E2E round trip!";

/** An RSA key pair and the self-signed certificate of its public key. */
async function createRsaCertificate(page: Page): Promise<{ certId: string; privKeyId: string }> {
    const { privKeyId, pubKeyId } = await createRsaKeyPair(page);
    await gotoAndWait(page, "/ui/certificates/certs/certify");
    await page.getByTestId("certify-method-public-key").click();
    await page.fill('input[placeholder="Enter public key ID"]', pubKeyId);
    await page.fill('input[placeholder="CN=John Doe,OU=Org Unit,O=Org Name,L=City,ST=State,C=US"]', "CN=CMS E2E,O=Cosmian");
    const text = await submitAndWaitForResponse(page);
    expect(text).toMatch(/certificate successfully created/i);
    const certId = text.match(/ID:\s*([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:_[a-z]+)?)/i);
    expect(certId).not.toBeNull();
    return { certId: certId![1], privKeyId };
}

/** Open the CMS page on the tab `tab` and return its pane: hidden panes stay mounted once visited. */
async function openTab(page: Page, tab: "Sign" | "Verify" | "Envelope" | "Open"): Promise<Locator> {
    await gotoAndWait(page, "/ui/certificates/certs/cms");
    await page.getByRole("tab", { name: tab, exact: true }).click();
    const pane = page.getByTestId(`cms-${tab.toLowerCase()}-form`);
    await pane.locator('[data-testid="submit-btn"]').waitFor({ state: "visible" });
    return pane;
}

async function submit(pane: Locator): Promise<string> {
    await pane.locator('[data-testid="submit-btn"]').click();
    const response = pane.locator('[data-testid="response-output"]');
    await response.waitFor({ state: "visible", timeout: 60_000 });
    return (await response.textContent()) ?? "";
}

async function submitForDownload(page: Page, pane: Locator): Promise<{ text: string; path: string }> {
    const [download]: [Download, string] = await Promise.all([page.waitForEvent("download", { timeout: 60_000 }), submit(pane)]);
    const path = await download.path();
    expect(path).not.toBeNull();
    return { text: await pane.locator('[data-testid="response-output"]').innerText(), path: path! };
}

async function sign(page: Page, keyId: string, file: string, options: { detached?: boolean; hash?: string } = {}): Promise<string> {
    const pane = await openTab(page, "Sign");
    await pane.locator('[data-testid="cms-sign-key-id"]').fill(keyId);
    await pane.locator('input[type="file"]').first().setInputFiles(file);
    if (options.hash) await selectOption(page, "cms-sign-hash-algorithm", options.hash);
    if (options.detached) await pane.locator('[data-testid="cms-sign-detached"]').check();
    const { text, path } = await submitForDownload(page, pane);
    expect(text).toMatch(/SignedData downloaded/i);
    return path;
}

async function verify(page: Page, caId: string, cms: string, content?: string): Promise<string> {
    const pane = await openTab(page, "Verify");
    await pane.locator('[data-testid="cms-verify-ca-certificate-id"]').fill(caId);
    await pane.locator('input[type="file"]').nth(0).setInputFiles(cms);
    if (content) await pane.locator('input[type="file"]').nth(1).setInputFiles(content);
    return submit(pane);
}

test.describe("CMS sign → verify", () => {
    test("attached SHA-512 signature verifies against the signer certificate", async ({ page }) => {
        const { certId, privKeyId } = await createRsaCertificate(page);
        const data = writeTempFile("cms-attached.txt", CONTENT);
        const p7s = await sign(page, privKeyId, data, { hash: "SHA-512" });
        // id-sha512 (2.16.840.1.101.3.4.2.3) is the digest algorithm of the message
        expect(fs.readFileSync(p7s).includes(Buffer.from("0609608648016503040203", "hex"))).toBe(true);
        expect(await verify(page, certId, p7s)).toMatch(/Signature verified/i);
    });

    test("detached signature verifies with its content only", async ({ page }) => {
        const { certId, privKeyId } = await createRsaCertificate(page);
        const data = writeTempFile("cms-detached.txt", CONTENT);
        const p7s = await sign(page, privKeyId, data, { detached: true });
        expect(fs.readFileSync(p7s).includes(Buffer.from(CONTENT))).toBe(false);
        expect(await verify(page, certId, p7s, data)).toMatch(/Signature verified/i);
        const other = writeTempFile("cms-detached-other.txt", `${CONTENT}!`);
        expect(await verify(page, certId, p7s, other)).toMatch(/signature is not valid/i);
    });
});

test.describe("CMS envelope → open", () => {
    test("the recipient key opens the EnvelopedData, another key does not", async ({ page }) => {
        const { certId, privKeyId } = await createRsaCertificate(page);
        const { privKeyId: strangerKeyId } = await createRsaCertificate(page);
        const data = writeTempFile("cms-secret.txt", CONTENT);

        const envelope = await openTab(page, "Envelope");
        await envelope.locator('[data-testid="cms-envelope-certificate-ids"]').fill(certId);
        await envelope.locator('input[type="file"]').first().setInputFiles(data);
        await selectOption(page, "cms-envelope-content-encryption-algorithm", "AES-128-CBC");
        const { text, path: p7m } = await submitForDownload(page, envelope);
        expect(text).toMatch(/EnvelopedData downloaded/i);
        expect(fs.readFileSync(p7m).includes(Buffer.from(CONTENT))).toBe(false);

        const open = await openTab(page, "Open");
        await open.locator('[data-testid="cms-open-key-id"]').fill(privKeyId);
        await open.locator('input[type="file"]').first().setInputFiles(p7m);
        const { path: opened } = await submitForDownload(page, open);
        expect(fs.readFileSync(opened).toString("utf-8")).toBe(CONTENT);

        const refused = await openTab(page, "Open");
        await refused.locator('[data-testid="cms-open-key-id"]').fill(strangerKeyId);
        await refused.locator('input[type="file"]').first().setInputFiles(p7m);
        expect(await submit(refused)).toMatch(/error|failed/i);
    });
});
