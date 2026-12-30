import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import React from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, test, vi } from "vitest";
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

    test("3. round-trip button updates both active verb and input synchronously in the same commit", async () => {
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

        // Click round-trip: both the input value AND the submit button label ("Decrypt") must update immediately.
        fireEvent.click(screen.getByTestId("studio-roundtrip-btn"));
        expect(screen.getByTestId("studio-input-text")).toHaveValue(ciphertextB64);
        expect(screen.getByTestId("studio-submit-btn")).toHaveTextContent(/^Decrypt$/);
    });
});
