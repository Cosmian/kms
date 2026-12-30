import { beforeAll, describe, expect, test } from "vitest";

import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";

import { getNoTTLVRequest, sendKmipRequest } from "../../src/utils/utils";
import init, * as wasm from "../../src/wasm/pkg";
import * as wasmClient from "../../src/wasm/pkg/cosmian_kms_client_wasm";

const KMS_URL = process.env.KMS_URL ?? "http://localhost:9998";

async function waitForKmsServer(): Promise<void> {
    const deadline = Date.now() + 120_000;
    let lastError: unknown;
    while (Date.now() < deadline) {
        try {
            await getNoTTLVRequest("/version", KMS_URL);
            return;
        } catch (e) {
            lastError = e;
            await new Promise((r) => setTimeout(r, 1000));
        }
    }
    throw new Error(`KMS server not reachable at ${KMS_URL}. Last error: ${String(lastError)}`);
}

type LocatePage = { ids: string[]; locatedItems: unknown };

async function locate(options: Record<string, unknown>): Promise<LocatePage> {
    const response = await wasm.parse_locate_ttlv_response(await sendKmipRequest(wasm.locate_ttlv_request(options), KMS_URL));
    return {
        ids: Array.isArray(response.UniqueIdentifier) ? (response.UniqueIdentifier as string[]) : [],
        locatedItems: response.LocatedItems,
    };
}

describe("KMS Locate paging (MaximumItems / OffsetItems)", () => {
    beforeAll(async () => {
        await waitForKmsServer();
        const wasmBytes = await readFile(new URL("../../src/wasm/pkg/cosmian_kms_client_wasm_bg.wasm", import.meta.url));
        await init({ module_or_path: wasmBytes });
    });

    test("pages are disjoint, cover every match, and only a complete answer carries LocatedItems", async () => {
        // a tag unique to this test: the server is shared with other tests
        const tags = [`paging-${randomUUID()}`];
        const keys: string[] = [];
        for (let i = 0; i < 3; i++) {
            const created = await sendKmipRequest(
                wasm.create_sym_key_ttlv_request(undefined, tags, 256, "Aes", false, undefined, undefined),
                KMS_URL,
            );
            keys.push(((await wasm.parse_create_ttlv_response(created)) as { UniqueIdentifier: string }).UniqueIdentifier);
        }

        try {
            const first = await locate({ tags, maximum_items: 2 });
            expect(first.ids).toHaveLength(2);
            expect(first.locatedItems ?? null).toBeNull();

            // numeric strings are accepted, as form inputs give them
            const second = await locate({ tags, maximum_items: "2", offset_items: "2" });
            expect(second.ids).toHaveLength(1);
            expect(second.locatedItems ?? null).toBeNull();
            expect([...first.ids, ...second.ids].sort()).toEqual([...keys].sort());

            const all = await locate({ tags, maximum_items: 5 });
            expect([...all.ids].sort()).toEqual([...keys].sort());
            expect(all.locatedItems).toBe(3);

            expect(() => wasm.locate_ttlv_request({ tags, maximum_items: "abc" })).toThrow(/Invalid options/);
        } finally {
            for (const id of keys) {
                await sendKmipRequest(wasmClient.revoke_ttlv_request(id, "vitest cleanup"), KMS_URL).catch(() => undefined);
                await sendKmipRequest(wasmClient.destroy_ttlv_request(id, true), KMS_URL).catch(() => undefined);
            }
        }
    });
});
