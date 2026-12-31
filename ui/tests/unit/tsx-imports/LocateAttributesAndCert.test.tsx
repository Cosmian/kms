import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import React from "react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, test, vi } from "vitest";
import { LocateDetailPanel } from "../../../src/components/locate/LocateDetailPanel";
import type { LocateObjectRow } from "../../../src/components/locate/locateTypes";
import { AuthContext } from "../../../src/contexts/AuthContextDef";
import "../../../src/i18n";
import * as utils from "../../../src/utils/utils";
import * as wasm from "../../../src/wasm/pkg";

const AUTH_CTX = {
    serverUrl: "http://127.0.0.1:9998",
    setServerUrl: () => {},
    userId: "admin",
    setUserId: () => {},
    login: async () => {},
    logout: async () => {},
};

const NOOP_LIFECYCLE = {
    onActivate: async () => {},
    onToggleDisable: async () => {},
    onToggleArchive: async () => {},
    onOpenDialog: () => {},
    onRefreshRow: async () => {},
};

afterEach(() => {
    vi.restoreAllMocks();
});

describe("F26 & F27 — Readable grouped Attributes view and X.509 Certificate summary", () => {
    test("F26: groups attributes into Identity, State & Dates, Links, and Usage (decoding mask 2108 into words) with a Show raw data switch", async () => {
        const attrMap = new Map<string, unknown>([
            ["ObjectType", "SymmetricKey"],
            ["CryptographicAlgorithm", "AES"],
            ["CryptographicLength", 256],
            ["KeyFormatType", "Raw"],
            ["State", "Active"],
            ["InitialDate", 1_735_689_600_000],
            ["CryptographicUsageMask", 2108],
            ["Link", [{ LinkType: "PublicKeyLink", LinkedObjectIdentifier: "linked-pub-99" }]],
        ]);

        vi.spyOn(wasm, "get_attributes_ttlv_request").mockReturnValue({} as never);
        vi.spyOn(utils, "sendKmipRequest").mockResolvedValue("{}");
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockResolvedValue(attrMap as never);

        const row: LocateObjectRow = {
            object_id: "sym-2108",
            state: "Active",
            attributes: { ObjectType: "SymmetricKey", KeyFormatType: "Raw" },
            meta: { object_type: "SymmetricKey", cryptographic_algorithm: "AES", cryptographic_length: 256 },
        };

        render(
            <AuthContext.Provider value={AUTH_CTX}>
                <MemoryRouter>
                    <LocateDetailPanel
                        row={row}
                        activeTab="attributes"
                        onTabChange={() => {}}
                        onClose={() => {}}
                        serverUrl={AUTH_CTX.serverUrl}
                        isFips={true}
                        onVerbChange={() => {}}
                        onRoundTrip={() => {}}
                        onInspectUid={() => {}}
                        lifecycle={NOOP_LIFECYCLE}
                        refreshVersion={0}
                    />
                </MemoryRouter>
            </AuthContext.Provider>,
        );

        // Usage mask 2108 (0x83C) must be shown in words, NOT only raw 2108
        expect(await screen.findByText(/Encrypt, Decrypt, Wrap Key, Unwrap Key, Key Agreement/)).toBeInTheDocument();
        expect(screen.getByText(/linked-pub-99/)).toBeInTheDocument();

        // Raw HashMapDisplay is hidden until "Show raw data" switch is toggled
        expect(screen.queryByText(/HashMap Preview/i)).not.toBeInTheDocument();
        fireEvent.click(screen.getByTestId("locate-attributes-raw-switch"));
        expect(await screen.findByText(/HashMap Preview/i)).toBeInTheDocument();
    });

    test("F27: Certificate Attributes tab displays Valid from, Expires, Subject, Issuer, and Serial number in hex", async () => {
        vi.spyOn(wasm, "get_attributes_ttlv_request").mockReturnValue({ op: "attrs" } as never);
        vi.spyOn(wasm, "export_certificate_ttlv_request").mockReturnValue({ op: "export-cert" } as never);
        vi.spyOn(utils, "sendKmipRequest").mockImplementation(async (req: object) => JSON.stringify(req));
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockResolvedValue(
            new Map<string, unknown>([
                ["ObjectType", "Certificate"],
                ["CertificateType", "X_509"],
                ["State", "Active"],
            ]) as never,
        );
        vi.spyOn(wasm, "parse_certificate_summary_from_export_ttlv_response").mockReturnValue({
            subject: "CN=leaf.acme.internal",
            issuer: "CN=root.acme.internal",
            serial_hex: "01ab23cd",
            not_before_ms: 1_735_689_600_000,
            not_after_ms: 2_051_222_400_000,
        });

        const certRow: LocateObjectRow = {
            object_id: "cert-x509-1",
            state: "Active",
            attributes: { ObjectType: "Certificate" },
            meta: { object_type: "Certificate" },
        };

        render(
            <AuthContext.Provider value={AUTH_CTX}>
                <MemoryRouter>
                    <LocateDetailPanel
                        row={certRow}
                        activeTab="attributes"
                        onTabChange={() => {}}
                        onClose={() => {}}
                        serverUrl={AUTH_CTX.serverUrl}
                        isFips={true}
                        onVerbChange={() => {}}
                        onRoundTrip={() => {}}
                        onInspectUid={() => {}}
                        lifecycle={NOOP_LIFECYCLE}
                        refreshVersion={0}
                    />
                </MemoryRouter>
            </AuthContext.Provider>,
        );

        await waitFor(() => {
            expect(screen.getByTestId("locate-cert-summary")).toBeInTheDocument();
        });
        expect(screen.getByTestId("locate-cert-summary")).toHaveTextContent("CN=leaf.acme.internal");
        expect(screen.getByTestId("locate-cert-summary")).toHaveTextContent("CN=root.acme.internal");
        expect(screen.getByTestId("locate-cert-summary")).toHaveTextContent("01ab23cd");
    });
});
