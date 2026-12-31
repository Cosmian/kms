import { describe, expect, test } from "vitest";

import * as wasm from "../../src/wasm/pkg";

const PARAMS = "LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4,LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8";

describe("create_hss_lms_key_pair_ttlv_request", () => {
    test("carries the HSM private key id and the hss-parameters vendor attribute", () => {
        const request = JSON.stringify(wasm.create_hss_lms_key_pair_ttlv_request("hsm::0::hss", PARAMS, ["t1"], {}));
        expect(request).toContain("hsm::0::hss");
        expect(request).toContain("hss-parameters");
        expect(request).toContain(PARAMS);
    });

    test("returns the parser error on an invalid parameter set", () => {
        expect(() => wasm.create_hss_lms_key_pair_ttlv_request("hsm::0::hss", "lms_sha256_m32_h5/LMOTS_SHA256_N32_W8", [], {})).toThrow(
            /unknown LMS type/,
        );
        expect(() => wasm.create_hss_lms_key_pair_ttlv_request("hsm::0::hss", "LMS_SHA256_M32_H5/LMOTS_SHA256_N24_W8", [], {})).toThrow(
            /different hash functions/,
        );
    });
});
