import { describe, expect, it } from "vitest";
import { fromBase64Url, toBase64Url } from "../../src/utils/cms";

describe("cms base64url", () => {
    it("round-trips every byte value without padding", () => {
        const bytes = Uint8Array.from({ length: 256 }, (_, i) => i);
        const encoded = toBase64Url(bytes);
        expect(encoded).not.toMatch(/[+/=]/);
        expect(Array.from(fromBase64Url(encoded))).toEqual(Array.from(bytes));
    });

    it("handles large inputs", () => {
        const bytes = new Uint8Array(200_000).fill(0xfb);
        expect(fromBase64Url(toBase64Url(bytes)).length).toBe(200_000);
    });
});
