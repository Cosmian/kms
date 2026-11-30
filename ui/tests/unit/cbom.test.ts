import { expect, test } from "vitest";

import {
    assetSafety,
    cbomAssets,
    countBySafety,
    fetchCbom,
    mergeCbomPages,
    type CbomComponent,
    type CbomDocument,
} from "../../src/utils/cbom";

const algorithm = (ref: string): CbomComponent => ({ "bom-ref": ref, name: ref, cryptoProperties: { assetType: "algorithm" } });
const asset = (ref: string, safety: string): CbomComponent => ({
    "bom-ref": ref,
    name: ref,
    cryptoProperties: { assetType: "related-crypto-material" },
    properties: [{ name: "cosmian:quantum-safety", value: safety }],
});
const page = (components: CbomComponent[], next?: number): CbomDocument => ({
    metadata: { properties: next === undefined ? [] : [{ name: "cosmian:cbom-next-offset", value: String(next) }] },
    components,
});

test("algorithm components are not counted as assets", () => {
    const document = page([algorithm("alg-rsa-2048"), asset("a", "vulnerable"), asset("b", "safe")]);
    expect(cbomAssets(document).map((c) => c["bom-ref"])).toEqual(["a", "b"]);
    expect(countBySafety(document)).toEqual({ vulnerable: 1, "at-risk": 0, safe: 1, unknown: 0 });
    expect(assetSafety({ "bom-ref": "x", name: "x" })).toBe("unknown");
});

test("pages are merged without duplicating shared algorithms", () => {
    const merged = mergeCbomPages(page([algorithm("alg"), asset("a", "safe")], 1), page([algorithm("alg"), asset("b", "at-risk")]));
    expect(merged.components.map((c) => c["bom-ref"])).toEqual(["alg", "a", "b"]);
    // the merged document carries its own counters and no cursor: it is complete
    const props = Object.fromEntries((merged.metadata?.properties ?? []).map((p) => [p.name, p.value]));
    expect(props).toEqual({
        "cosmian:cbom-assets": "2",
        "cosmian:cbom-vulnerable": "0",
        "cosmian:cbom-at-risk": "1",
        "cosmian:cbom-safe": "1",
        "cosmian:cbom-unknown": "0",
    });
});

test("fetchCbom follows the next-offset cursor and sends the filters", async () => {
    const calls: string[] = [];
    const pages = [page([asset("a", "safe")], 1), page([asset("b", "vulnerable")])];
    const document = await fetchCbom("https://kms", { tags: "t1,t2", state: "" }, async (path) => {
        calls.push(path);
        return pages[calls.length - 1];
    });
    expect(calls).toEqual(["/v1/inventory/cbom?tags=t1%2Ct2&offset=0", "/v1/inventory/cbom?tags=t1%2Ct2&offset=1"]);
    expect(countBySafety(document)).toEqual({ vulnerable: 1, "at-risk": 0, safe: 1, unknown: 0 });
});
