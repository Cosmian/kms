import { beforeEach, expect, test, vi } from "vitest";

const sent: string[] = [];
let failOn: string | undefined;

vi.mock("../../src/wasm/pkg", () => ({
    set_rotate_interval_ttlv_request: (id: string, v: bigint) => `interval:${id}:${v}`,
    set_rotate_offset_ttlv_request: (id: string, v: bigint) => `offset:${id}:${v}`,
    set_rotate_name_ttlv_request: (id: string, name: string) => `name:${id}:${name}`,
    destroy_ttlv_request: (id: string, remove: boolean) => `destroy:${id}:${remove}`,
}));
vi.mock("../../src/utils/utils", () => ({
    sendKmipRequest: async (req: string) => {
        sent.push(req);
        if (failOn && req.startsWith(failOn)) throw new Error("boom");
        return "ok";
    },
}));

import { applyCertificateRotationPolicy, applyRotationPolicy } from "../../src/utils/rotationPolicy";

beforeEach(() => {
    sent.length = 0;
    failOn = undefined;
});

test("a cleared interval (null) is skipped instead of throwing on BigInt(null)", async () => {
    await applyRotationPolicy("k", { rotateInterval: null, rotateOffset: null, enrollKeyset: false }, "url");
    expect(sent).toEqual([]);
});

test("applies interval, offset and keyset name in order", async () => {
    await applyRotationPolicy("k", { rotateInterval: 60, rotateOffset: 5, enrollKeyset: true }, "url");
    expect(sent).toEqual(["interval:k:60", "offset:k:5", "name:k:k"]);
});

test("a failing step destroys every created key and rethrows the original error", async () => {
    failOn = "name:";
    await expect(applyRotationPolicy("sk", { enrollKeyset: true }, "url", ["sk", "pk"])).rejects.toThrow("boom");
    expect(sent).toEqual(["name:sk:sk", "destroy:sk:true", "destroy:pk:true"]);
});

test("certificates apply a schedule only after enrolling", async () => {
    await applyCertificateRotationPolicy("cert", { rotateInterval: 60, rotateOffset: 5 }, "url");
    expect(sent).toEqual([]);

    await applyCertificateRotationPolicy("cert", { enrollKeyset: true, rotateInterval: 60, rotateOffset: 5 }, "url");
    expect(sent).toEqual(["name:cert:cert", "interval:cert:60", "offset:cert:5"]);
});

test("a failing certificate schedule does not destroy the issued certificate", async () => {
    failOn = "interval:";
    await expect(applyCertificateRotationPolicy("cert", { enrollKeyset: true, rotateInterval: 60 }, "url")).rejects.toThrow(
        "boom",
    );
    expect(sent).toEqual(["name:cert:cert", "interval:cert:60"]);
});
