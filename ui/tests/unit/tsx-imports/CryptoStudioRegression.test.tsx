import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import React from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, test, vi } from "vitest";

let deferSetSearchParams = false;

vi.mock("react-router-dom", async (importOriginal) => {
    const actual = await importOriginal<typeof import("react-router-dom")>();
    return {
        ...actual,
        useSearchParams: (init?: Parameters<typeof actual.useSearchParams>[0]) => {
            const [params, setParams] = actual.useSearchParams(init);
            const wrappedSetParams: typeof setParams = (nextInit, navOpts) => {
                if (deferSetSearchParams) {
                    setTimeout(() => {
                        setParams(nextInit, navOpts);
                    }, 55);
                    return;
                }
                setParams(nextInit, navOpts);
            };
            return [params, wrappedSetParams] as ReturnType<typeof actual.useSearchParams>;
        },
    };
});
import CryptoStudioPage from "../../../src/actions/Unified/CryptoStudioPage";
import CryptoActionPanel from "../../../src/components/crypto/CryptoActionPanel";
import { AuthContext } from "../../../src/contexts/AuthContextDef";
import "../../../src/i18n";
import type { KmsObjectSummary } from "../../../src/utils/keyCapabilities";
import * as utils from "../../../src/utils/utils";
import * as wasm from "../../../src/wasm/pkg";

const KEY_A_PUB: KmsObjectSummary = {
    uid: "key-a",
    objectType: "PublicKey",
    algorithm: "EC",
    state: "Active",
    meta: {},
};

const KEY_B_PUB: KmsObjectSummary = {
    uid: "key-b",
    objectType: "PublicKey",
    algorithm: "EC",
    state: "Active",
    meta: {},
};

const SYM_KEY_A: KmsObjectSummary = {
    uid: "sym-a",
    objectType: "SymmetricKey",
    algorithm: "AES",
    length: 256,
    state: "Active",
    meta: {},
};

const AUTH_CTX = {
    serverUrl: "http://127.0.0.1:9998",
    setServerUrl: () => {},
    userId: "admin",
    setUserId: () => {},
    login: async () => {},
    logout: async () => {},
};

function wrapRouter(ui: React.ReactElement, initialEntry = "/crypto-studio") {
    return render(
        <AuthContext.Provider value={AUTH_CTX}>
            <MemoryRouter initialEntries={[initialEntry]}>{ui}</MemoryRouter>
        </AuthContext.Provider>,
    );
}

afterEach(() => {
    deferSetSearchParams = false;
    vi.restoreAllMocks();
});

describe("CryptoActionPanel & CryptoStudioPage regressions", () => {
    test("1. clears verification result immediately when key changes (including via undefined transition)", async () => {
        vi.spyOn(wasm, "signature_verify_ttlv_request").mockResolvedValue({} as never);
        vi.spyOn(utils, "sendKmipRequest").mockResolvedValue("{}");
        vi.spyOn(wasm, "parse_signature_verify_ttlv_response").mockResolvedValue({
            ValidityIndicator: "Valid",
        } as never);

        const { rerender } = wrapRouter(<CryptoActionPanel object={KEY_A_PUB} keyId="key-a" verb="verify" hideVerbSelector />);

        fireEvent.change(screen.getByTestId("studio-input-text"), { target: { value: "hello" } });
        fireEvent.change(screen.getByTestId("studio-signature-input"), { target: { value: "deadbeef" } });
        fireEvent.click(screen.getByTestId("studio-submit-btn"));

        expect(await screen.findByTestId("studio-verify-result")).toHaveTextContent(/Signature is valid/i);

        // User starts typing key-b in CryptoStudioPage: object temporarily becomes undefined while keyId is "key-b", then resolves to KEY_B_PUB.
        rerender(
            <AuthContext.Provider value={AUTH_CTX}>
                <MemoryRouter initialEntries={["/crypto-studio"]}>
                    <CryptoActionPanel object={undefined} keyId="key-b" verb="verify" hideVerbSelector />
                </MemoryRouter>
            </AuthContext.Provider>,
        );

        expect(screen.queryByTestId("studio-verify-result")).not.toBeInTheDocument();

        rerender(
            <AuthContext.Provider value={AUTH_CTX}>
                <MemoryRouter initialEntries={["/crypto-studio"]}>
                    <CryptoActionPanel object={KEY_B_PUB} keyId="key-b" verb="verify" hideVerbSelector />
                </MemoryRouter>
            </AuthContext.Provider>,
        );

        expect(screen.queryByTestId("studio-verify-result")).not.toBeInTheDocument();
    });

    test("2. ignores slow Encrypt reply if user switches to Decrypt or changes key before the server answers", async () => {
        let resolveSlowServer!: (value: string) => void;
        const slowPromise = new Promise<string>((resolve) => {
            resolveSlowServer = resolve;
        });

        vi.spyOn(wasm, "encrypt_sym_ttlv_request").mockReturnValue({} as never);
        vi.spyOn(utils, "sendKmipRequest").mockImplementation(() => slowPromise);
        vi.spyOn(wasm, "parse_encrypt_ttlv_response").mockResolvedValue({
            IVCounterNonce: new Uint8Array([1, 2, 3]),
            Data: new Uint8Array([4, 5, 6]),
            AuthenticatedEncryptionTag: new Uint8Array([7, 8, 9]),
        } as never);

        const { rerender } = wrapRouter(<CryptoActionPanel object={SYM_KEY_A} keyId="sym-a" verb="encrypt" hideVerbSelector />);

        fireEvent.change(screen.getByTestId("studio-input-text"), { target: { value: "top-secret" } });
        fireEvent.click(screen.getByTestId("studio-submit-btn"));

        // Switch to Decrypt while Encrypt is still in flight.
        rerender(
            <AuthContext.Provider value={AUTH_CTX}>
                <MemoryRouter initialEntries={["/crypto-studio"]}>
                    <CryptoActionPanel object={SYM_KEY_A} keyId="sym-a" verb="decrypt" hideVerbSelector />
                </MemoryRouter>
            </AuthContext.Provider>,
        );

        await act(async () => {
            resolveSlowServer("{}");
            await Promise.resolve();
        });

        expect(screen.queryByTestId("studio-output")).not.toBeInTheDocument();
    });

    test("3. round-trip button never renders a torn frame where input updated before verb when URL sync is async", async () => {
        // In Vite + BrowserRouter, setSearchParams updates asynchronously (~55 ms) via history/transition,
        // whereas MemoryRouter updates synchronously inside act(). Defer setSearchParams by 55 ms to verify
        // local activeVerb updates in the exact same commit as the handoff input (fails without local activeVerb).
        deferSetSearchParams = true;

        vi.spyOn(wasm, "get_attributes_ttlv_request").mockReturnValue({} as never);
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockResolvedValue({
            object_type: "SymmetricKey",
            cryptographic_algorithm: "AES",
            cryptographic_length: 256,
            state: "Active",
        } as never);
        vi.spyOn(wasm, "encrypt_sym_ttlv_request").mockReturnValue({} as never);
        vi.spyOn(utils, "sendKmipRequest").mockResolvedValue("{}");
        vi.spyOn(wasm, "parse_encrypt_ttlv_response").mockResolvedValue({
            IVCounterNonce: new Uint8Array([10, 20]),
            Data: new Uint8Array([30, 40]),
            AuthenticatedEncryptionTag: new Uint8Array([50, 60]),
        } as never);

        render(
            <AuthContext.Provider value={AUTH_CTX}>
                <MemoryRouter initialEntries={["/crypto-studio?verb=encrypt&key=sym-a"]}>
                    <Routes>
                        <Route path="/crypto-studio" element={<CryptoStudioPage />} />
                    </Routes>
                </MemoryRouter>
            </AuthContext.Provider>,
        );

        await waitFor(() => {
            expect(screen.getByTestId("studio-key-metadata")).toHaveTextContent(/SymmetricKey/);
        });

        fireEvent.change(screen.getByTestId("studio-input-text"), { target: { value: "hello-sync" } });
        fireEvent.click(screen.getByTestId("studio-submit-btn"));

        const outputEl = await screen.findByTestId("studio-output");
        const ciphertextB64 = outputEl.textContent ?? "";
        expect(ciphertextB64.length).toBeGreaterThan(0);

        // Immediately after click (before the 55 ms URL update fires), both input AND verb must already be Decrypt.
        fireEvent.click(screen.getByTestId("studio-roundtrip-btn"));
        expect(screen.getByTestId("studio-input-text")).toHaveValue(ciphertextB64);
        expect(screen.getByTestId("studio-submit-btn")).toHaveTextContent(/^Decrypt$/);
    });

    test("4a. clears signature verdict when message text, signature, or uploaded file changes, and ignores slow reply after edit", async () => {
        vi.spyOn(wasm, "signature_verify_ttlv_request").mockResolvedValue({} as never);
        vi.spyOn(utils, "sendKmipRequest").mockResolvedValue("{}");
        vi.spyOn(wasm, "parse_signature_verify_ttlv_response").mockResolvedValue({
            ValidityIndicator: "Valid",
        } as never);

        wrapRouter(<CryptoActionPanel object={KEY_A_PUB} keyId="key-a" verb="verify" hideVerbSelector />);

        // 1) Text input verify -> edit message -> verdict must disappear immediately
        fireEvent.change(screen.getByTestId("studio-input-text"), { target: { value: "signed message" } });
        fireEvent.change(screen.getByTestId("studio-signature-input"), { target: { value: "deadbeef" } });
        fireEvent.click(screen.getByTestId("studio-submit-btn"));
        expect(await screen.findByTestId("studio-verify-result")).toHaveTextContent(/Signature is valid/i);

        fireEvent.change(screen.getByTestId("studio-input-text"), { target: { value: "tampered message" } });
        expect(screen.queryByTestId("studio-verify-result")).not.toBeInTheDocument();

        // 2) File input verify -> upload a different file -> verdict must disappear immediately
        fireEvent.click(screen.getByTestId("studio-input-mode-file"));
        const fileInput = screen.getByTestId("studio-input-file");
        const file1 = new File([new Uint8Array([1, 2, 3])], "payload.bin", { type: "application/octet-stream" });
        await act(async () => {
            fireEvent.change(fileInput, { target: { files: [file1] } });
            await file1.arrayBuffer();
        });

        fireEvent.click(screen.getByTestId("studio-submit-btn"));
        expect(await screen.findByTestId("studio-verify-result")).toHaveTextContent(/Signature is valid/i);

        // Upload a second file with the SAME filename but different bytes -> verdict must still clear!
        // Note: rc-upload remounts <input type="file" key={uid}> after each upload, so re-query getByTestId.
        const file2 = new File([new Uint8Array([9, 9, 9])], "payload.bin", { type: "application/octet-stream" });
        await act(async () => {
            fireEvent.change(screen.getByTestId("studio-input-file"), { target: { files: [file2] } });
            await file2.arrayBuffer();
        });
        expect(screen.queryByTestId("studio-verify-result")).not.toBeInTheDocument();

        // 3) Slow server reply arriving AFTER user edits input must be ignored
        let resolveSlow!: (v: string) => void;
        vi.spyOn(utils, "sendKmipRequest").mockImplementation(
            () =>
                new Promise<string>((r) => {
                    resolveSlow = r;
                }),
        );
        fireEvent.click(screen.getByTestId("studio-input-mode-text"));
        fireEvent.change(screen.getByTestId("studio-input-text"), { target: { value: "msg-v1" } });
        await act(async () => {
            fireEvent.click(screen.getByTestId("studio-submit-btn"));
            await Promise.resolve();
        });

        // Edit message while Verify is in flight
        fireEvent.change(screen.getByTestId("studio-input-text"), { target: { value: "msg-v2" } });

        await act(async () => {
            resolveSlow("{}");
            await Promise.resolve();
        });
        expect(screen.queryByTestId("studio-verify-result")).not.toBeInTheDocument();
    });

    test("4b. clears MAC output and MAC verify verdict when payload, file, MAC tag, or MAC options change", async () => {
        vi.spyOn(wasm, "mac_ttlv_request").mockReturnValue({} as never);
        vi.spyOn(wasm, "mac_verify_ttlv_request").mockReturnValue({} as never);
        const sendSpy = vi
            .spyOn(utils, "sendKmipRequest")
            .mockResolvedValue(JSON.stringify({ value: [{ tag: "MACData", value: "aabbccdd" }] }));

        wrapRouter(<CryptoActionPanel object={SYM_KEY_A} keyId="sym-a" verb="mac" hideVerbSelector />);

        // Compute MAC on text -> edit text -> MAC output disappears
        fireEvent.change(screen.getByTestId("studio-input-text"), { target: { value: "mac-msg-1" } });
        fireEvent.click(screen.getByTestId("studio-submit-btn"));
        expect(await screen.findByTestId("studio-output")).toHaveTextContent("aabbccdd");

        fireEvent.change(screen.getByTestId("studio-input-text"), { target: { value: "mac-msg-2" } });
        expect(screen.queryByTestId("studio-output")).not.toBeInTheDocument();

        // Switch to MAC Verify -> verify valid -> edit MAC tag or message -> verdict disappears
        sendSpy.mockResolvedValue(JSON.stringify({ value: [{ tag: "ValidityIndicator", value: "Valid" }] }));
        fireEvent.click(screen.getByTestId("studio-mac-verify"));
        fireEvent.change(screen.getByTestId("studio-mac-tag-input"), { target: { value: "aabbccdd" } });
        fireEvent.click(screen.getByTestId("studio-submit-btn"));
        expect(await screen.findByTestId("studio-verify-result")).toHaveTextContent(/valid/i);

        fireEvent.change(screen.getByTestId("studio-mac-tag-input"), { target: { value: "aabbccde" } });
        expect(screen.queryByTestId("studio-verify-result")).not.toBeInTheDocument();

        // MAC Verify with file input -> upload new file -> verdict disappears immediately
        fireEvent.click(screen.getByTestId("studio-input-mode-file"));
        const fileInput = screen.getByTestId("studio-input-file");
        const macFile1 = new File([new Uint8Array([10, 20, 30])], "mac.bin", { type: "application/octet-stream" });
        await act(async () => {
            fireEvent.change(fileInput, { target: { files: [macFile1] } });
            await macFile1.arrayBuffer();
        });
        fireEvent.change(screen.getByTestId("studio-mac-tag-input"), { target: { value: "aabbccdd" } });
        fireEvent.click(screen.getByTestId("studio-submit-btn"));
        expect(await screen.findByTestId("studio-verify-result")).toHaveTextContent(/valid/i);

        const macFile2 = new File([new Uint8Array([40, 50, 60])], "mac.bin", { type: "application/octet-stream" });
        await act(async () => {
            fireEvent.change(screen.getByTestId("studio-input-file"), { target: { files: [macFile2] } });
            await macFile2.arrayBuffer();
        });
        expect(screen.queryByTestId("studio-verify-result")).not.toBeInTheDocument();
    });

    test("5. clearing Object ID hides previous key details and pressing Encrypt stops loading with missing-key error", async () => {
        vi.spyOn(wasm, "get_attributes_ttlv_request").mockReturnValue({} as never);
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockResolvedValue({
            object_type: "SymmetricKey",
            cryptographic_algorithm: "AES",
            cryptographic_length: 256,
            state: "Active",
        } as never);
        vi.spyOn(utils, "sendKmipRequest").mockResolvedValue("{}");

        render(
            <AuthContext.Provider value={AUTH_CTX}>
                <MemoryRouter initialEntries={["/crypto-studio?verb=encrypt&key=sym-a"]}>
                    <Routes>
                        <Route path="/crypto-studio" element={<CryptoStudioPage />} />
                    </Routes>
                </MemoryRouter>
            </AuthContext.Provider>,
        );

        await waitFor(() => {
            expect(screen.getByTestId("studio-key-metadata")).toHaveTextContent(/SymmetricKey/);
        });

        // Clear the Object ID input field: old key details must disappear immediately.
        fireEvent.change(screen.getByTestId("studio-key-id-input"), { target: { value: "" } });
        expect(screen.queryByTestId("studio-key-metadata")).not.toBeInTheDocument();

        // Press Encrypt with blank Object ID: must show "Please enter or select a key ID." and NOT stay loading.
        fireEvent.change(screen.getByTestId("studio-input-text"), { target: { value: "secret" } });
        fireEvent.click(screen.getByTestId("studio-submit-btn"));

        expect(await screen.findByTestId("studio-error-alert")).toHaveTextContent(/Please enter or select a key ID/i);
        expect(screen.getByTestId("studio-submit-btn")).not.toHaveClass("ant-btn-loading");
    });

    test("6 (F16). decodes symmetric authentication data as hex bytes and rejects non-hex AAD", async () => {
        const encSpy = vi.spyOn(wasm, "encrypt_sym_ttlv_request").mockReturnValue({} as never);
        vi.spyOn(utils, "sendKmipRequest").mockResolvedValue("{}");
        vi.spyOn(wasm, "parse_encrypt_ttlv_response").mockResolvedValue({
            IVCounterNonce: new Uint8Array([1]),
            Data: new Uint8Array([2]),
            AuthenticatedEncryptionTag: new Uint8Array([3]),
        } as never);

        wrapRouter(<CryptoActionPanel object={SYM_KEY_A} keyId="sym-a" verb="encrypt" hideVerbSelector />);

        fireEvent.change(screen.getByTestId("studio-input-text"), { target: { value: "hello" } });
        fireEvent.change(screen.getByTestId("studio-sym-aad"), { target: { value: "not-hex!" } });
        fireEvent.click(screen.getByTestId("studio-submit-btn"));
        expect(await screen.findByTestId("studio-error-alert")).toBeInTheDocument();
        expect(encSpy).not.toHaveBeenCalled();

        fireEvent.change(screen.getByTestId("studio-sym-aad"), { target: { value: "aabbccdd" } });
        fireEvent.click(screen.getByTestId("studio-submit-btn"));
        await screen.findByTestId("studio-output");
        expect(encSpy).toHaveBeenCalledTimes(1);
        expect(Array.from(encSpy.mock.calls[0][4] as Uint8Array)).toEqual([0xaa, 0xbb, 0xcc, 0xdd]);
    });

    test("7 (F23). oversized file upload clears previous valid verification result on both input and signature uploads", async () => {
        vi.spyOn(wasm, "signature_verify_ttlv_request").mockResolvedValue({} as never);
        vi.spyOn(utils, "sendKmipRequest").mockResolvedValue("{}");
        vi.spyOn(wasm, "parse_signature_verify_ttlv_response").mockResolvedValue({
            ValidityIndicator: "Valid",
        } as never);

        wrapRouter(<CryptoActionPanel object={KEY_A_PUB} keyId="key-a" verb="verify" hideVerbSelector />);

        // Verify in file mode first so verifyResult is active while already in file mode
        fireEvent.click(screen.getByTestId("studio-input-mode-file"));
        const smallFile = new File([new Uint8Array([1, 2, 3])], "small.bin");
        await act(async () => {
            fireEvent.change(screen.getByTestId("studio-input-file"), { target: { files: [smallFile] } });
            await smallFile.arrayBuffer();
        });
        fireEvent.change(screen.getByTestId("studio-signature-input"), { target: { value: "deadbeef" } });
        fireEvent.click(screen.getByTestId("studio-submit-btn"));
        expect(await screen.findByTestId("studio-verify-result")).toHaveTextContent(/Signature is valid/i);

        // Choose a > 30 MB input file: error appears AND old valid verdict MUST disappear!
        const hugeFile = new File([new Uint8Array([1])], "huge.bin");
        Object.defineProperty(hugeFile, "size", { value: 35 * 1024 * 1024 });
        fireEvent.change(screen.getByTestId("studio-input-file"), { target: { files: [hugeFile] } });

        expect(await screen.findByTestId("studio-error-alert")).toHaveTextContent(/too large/i);
        expect(screen.queryByTestId("studio-verify-result")).not.toBeInTheDocument();
    });

    test("8 (F24). ignores out-of-order slow file read when a newer file was chosen or Clear was clicked", async () => {
        const hashSpy = vi.spyOn(wasm, "hash_ttlv_request").mockReturnValue({} as never);
        vi.spyOn(utils, "sendKmipRequest").mockResolvedValue("{}");
        vi.spyOn(wasm, "parse_hash_ttlv_response").mockReturnValue({ data: new Uint8Array([0x99]) } as never);

        wrapRouter(<CryptoActionPanel object={undefined} verb="hash" hideVerbSelector />);
        fireEvent.click(screen.getByTestId("studio-input-mode-file"));

        let resolveSlow!: (buf: ArrayBuffer) => void;
        const slowFile = new File([new Uint8Array([0x51, 0x00])], "slow.txt");
        slowFile.arrayBuffer = () =>
            new Promise<ArrayBuffer>((r) => {
                resolveSlow = r;
            });

        const fastBytes = new Uint8Array([0xfa, 0x57]);
        const fastFile = new File([fastBytes], "fast.txt");
        fastFile.arrayBuffer = async () => fastBytes.buffer;

        // Pick slow.txt first, then fast.txt before slow.txt finishes reading.
        fireEvent.change(screen.getByTestId("studio-input-file"), { target: { files: [slowFile] } });
        await act(async () => {
            fireEvent.change(screen.getByTestId("studio-input-file"), { target: { files: [fastFile] } });
            await Promise.resolve();
        });
        // Now slow.txt finishes reading late: it MUST be ignored!
        await act(async () => {
            resolveSlow(new Uint8Array([0x51, 0x00]).buffer);
            await Promise.resolve();
        });

        fireEvent.click(screen.getByTestId("studio-submit-btn"));
        await screen.findByTestId("studio-output");
        expect(hashSpy).toHaveBeenCalledWith(new Uint8Array([0xfa, 0x57]), "SHA256");
    });
});
