import { afterEach, expect, test, vi } from "vitest";

import { decodeUploadedSignature, extractSignatureBytes, sendKmipRequest } from "../../src/utils/utils";

afterEach(() => {
    vi.useRealTimers();
});

test("aborts a stalled KMIP request when given a timeout", async () => {
    vi.useFakeTimers();
    vi.stubGlobal(
        "fetch",
        vi.fn(
            (_input: RequestInfo | URL, init?: RequestInit) =>
                new Promise<Response>((_resolve, reject) => {
                    init?.signal?.addEventListener("abort", () => reject(new DOMException("The operation was aborted.", "AbortError")), {
                        once: true,
                    });
                }),
        ),
    );

    let error: unknown;
    void sendKmipRequest({}, "https://kms.example.test", { timeoutMs: 30_000 }).catch((reason: unknown) => {
        error = reason;
    });

    await vi.advanceTimersByTimeAsync(30_000);

    expect(error).toBeInstanceOf(DOMException);
});

test("leaves KMIP requests unbounded without a timeout", async () => {
    vi.useFakeTimers();
    let signal: AbortSignal | null | undefined;
    let resolveResponse: ((response: Response) => void) | undefined;
    vi.stubGlobal(
        "fetch",
        vi.fn(
            (_input: RequestInfo | URL, init?: RequestInit) =>
                new Promise<Response>((resolve) => {
                    signal = init?.signal;
                    resolveResponse = resolve;
                }),
        ),
    );

    const request = sendKmipRequest({}, "https://kms.example.test");
    await vi.advanceTimersByTimeAsync(30_000);

    expect(signal).toBeUndefined();
    if (!resolveResponse) throw new Error("Fetch did not start");
    resolveResponse(new Response(JSON.stringify({}), { status: 200 }));
    await expect(request).resolves.toBe("{}");
});

test("extractSignatureBytes handles Uint8Array, number[], base64, and alternate casings", () => {
    expect(extractSignatureBytes({ SignatureData: new Uint8Array([1, 2, 3]) })).toEqual(new Uint8Array([1, 2, 3]));
    expect(extractSignatureBytes({ signature_data: [4, 5, 6] })).toEqual(new Uint8Array([4, 5, 6]));
    expect(extractSignatureBytes({ signatureData: " AQID " })).toEqual(new Uint8Array([1, 2, 3]));
    expect(extractSignatureBytes({})).toEqual(new Uint8Array());
    expect(extractSignatureBytes(null)).toEqual(new Uint8Array());
});

test("decodeUploadedSignature decodes base64 and hex text, preserving raw bytes otherwise", () => {
    const raw = new Uint8Array([0xff, 0x00, 0xfe, 0x01]);
    expect(decodeUploadedSignature(raw)).toEqual(raw);
    expect(decodeUploadedSignature(undefined)).toBeUndefined();
    expect(decodeUploadedSignature(new Uint8Array())).toEqual(new Uint8Array());

    const b64 = new TextEncoder().encode("sig: AQIDBAUGBwgJCgsMDQ4PEA==");
    expect(decodeUploadedSignature(b64)).toEqual(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]));

    const hex = new TextEncoder().encode("0xdeadbeef");
    expect(decodeUploadedSignature(hex)).toEqual(new Uint8Array([0xde, 0xad, 0xbe, 0xef]));

    const unprefixedHex = new TextEncoder().encode("ab".repeat(256));
    expect(decodeUploadedSignature(unprefixedHex)).toEqual(new Uint8Array(256).fill(0xab));

    const sigBytes = Uint8Array.from({ length: 256 }, (_, i) => i);
    const fullB64 = btoa(String.fromCharCode(...sigBytes));
    const wrappedB64 = new TextEncoder().encode((fullB64.match(/.{1,64}/g) ?? []).join("\n"));
    expect(decodeUploadedSignature(wrappedB64)).toEqual(sigBytes);

    const labeledWrapped = new TextEncoder().encode(`sig: ${(fullB64.match(/.{1,64}/g) ?? []).join("\n")}`);
    expect(decodeUploadedSignature(labeledWrapped)).toEqual(sigBytes);

    const armoredWrapped = new TextEncoder().encode(
        `-----BEGIN SIGNATURE-----\n${(fullB64.match(/.{1,64}/g) ?? []).join("\n")}\n-----END SIGNATURE-----`,
    );
    expect(decodeUploadedSignature(armoredWrapped)).toEqual(sigBytes);
});
