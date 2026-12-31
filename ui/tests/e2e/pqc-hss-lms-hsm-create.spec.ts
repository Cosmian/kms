/**
 * HSS/LMS key pair creation on an HSM (PKCS#11 3.1 CKM_HSS), non-FIPS builds only.
 *
 * The E2E server has no HSM implementing CKM_HSS: the form is exercised up to the server, which
 * refuses a software (non-HSM) private key id with Feature_Not_Supported.
 */
import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { gotoAndWait, selectOptionById, submitAndWaitForResponse } from "./helpers";

const FIPS_MODE = process.env.PLAYWRIGHT_FIPS_MODE === "true";
const PARAMS = "LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4,LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8";

async function selectHssLms(page: Page): Promise<void> {
    await gotoAndWait(page, "/ui/pqc/keys/create");
    await selectOptionById(page, '[data-testid="pqc-algorithm-select"]', "HSS/LMS (HSM only)");
    await expect(page.locator('[data-testid="pqc-hss-private-key-id"]')).toBeVisible();
    await expect(page.locator('[data-testid="pqc-hss-parameters"]')).toBeVisible();
}

test.describe("HSS/LMS key pair creation on an HSM", () => {
    test.skip(FIPS_MODE, "HSS/LMS is available in non-FIPS builds only");

    test("a software key id is refused by the server", async ({ page }) => {
        await selectHssLms(page);
        await page.fill('[data-testid="pqc-hss-private-key-id"]', "hss-software-key");
        await page.fill('[data-testid="pqc-hss-parameters"]', PARAMS);
        const text = await submitAndWaitForResponse(page);
        expect(text).toMatch(/software HSS\/LMS keys are not supported/i);
    });

    test("an invalid parameter set shows the parser error", async ({ page }) => {
        await selectHssLms(page);
        await page.fill('[data-testid="pqc-hss-private-key-id"]', "hsm::0::hss");
        await page.fill('[data-testid="pqc-hss-parameters"]', "LMS_SHA256_M32_H5");
        const text = await submitAndWaitForResponse(page);
        expect(text).toMatch(/is not <LMS type>\/<LM-OTS type>/);
    });

    test("an empty HSM key id is blocked by form validation", async ({ page }) => {
        await selectHssLms(page);
        await page.fill('[data-testid="pqc-hss-parameters"]', PARAMS);
        await page.click('[data-testid="submit-btn"]');
        await expect(page.getByText("Please enter the HSM private key ID")).toBeVisible();
    });
});

test.describe("HSS/LMS in FIPS builds", () => {
    test.skip(!FIPS_MODE, "FIPS builds only");

    test("hss-lms is not offered", async ({ page }) => {
        await gotoAndWait(page, "/ui/pqc/keys/create");
        await page.locator('[data-testid="pqc-algorithm-select"]').click();
        const options = page.locator(".ant-select-dropdown:not(.ant-select-dropdown-hidden) .ant-select-item-option");
        // the dropdown is open and rendered before the absence is asserted
        await expect(options.first()).toBeVisible();
        await expect(options.filter({ hasText: "HSS/LMS" })).toHaveCount(0);
    });
});
