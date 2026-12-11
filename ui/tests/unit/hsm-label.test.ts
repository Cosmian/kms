import { expect, test } from "vitest";

import { extractHsmLabel, withoutHsmLabel } from "../../src/utils/hsmLabel";

const LABEL = "CKTAG1:434b54414731016101035f6b6b";

test("reads the hsm-label vendor attribute from Map entries", () => {
    const item = new Map<string, unknown>([
        ["VendorIdentification", "cosmian"],
        ["AttributeName", "hsm-label"],
        [
            "AttributeValue",
            new Map<string, unknown>([
                ["_t", "TextString"],
                ["_c", LABEL],
            ]),
        ],
    ]);
    expect(extractHsmLabel(new Map([["Attribute", [item]]]))).toBe(LABEL);
});

test("reads the hsm-label vendor attribute from plain objects", () => {
    const item = { VendorIdentification: "cosmian", AttributeName: "hsm-label", AttributeValue: { _t: "TextString", _c: LABEL } };
    expect(extractHsmLabel(new Map([["Attribute", [item]]]))).toBe(LABEL);
});

test("returns undefined without an hsm-label attribute", () => {
    expect(extractHsmLabel(new Map())).toBeUndefined();
    const tag = { AttributeName: "tag", AttributeValue: { _t: "TextString", _c: "[]" } };
    expect(extractHsmLabel(new Map([["Attribute", [tag]]]))).toBeUndefined();
});

test("withoutHsmLabel drops only the hsm-label vendor attribute", () => {
    const label = { AttributeName: "hsm-label", AttributeValue: { _t: "TextString", _c: LABEL } };
    const other = { AttributeName: "x509-extension", AttributeValue: { _t: "TextString", _c: "v" } };
    expect(withoutHsmLabel(new Map([["Attribute", [label, other]]])).get("Attribute")).toEqual([other]);
    expect(
        withoutHsmLabel(
            new Map([
                ["Attribute", [label]],
                ["Sensitive", false],
            ]),
        ).has("Attribute"),
    ).toBe(false);
});
