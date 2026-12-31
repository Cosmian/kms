import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import React from "react";
import { MemoryRouter, Route, Routes, useNavigate } from "react-router-dom";
import { afterEach, describe, expect, test, vi } from "vitest";
import Locate from "../../../src/components/common/Locate";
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

const OtherPage: React.FC = () => {
    const navigate = useNavigate();
    return (
        <button type="button" data-testid="return-to-locate" onClick={() => navigate("/locate")}>
            Go to Locate
        </button>
    );
};

afterEach(() => {
    vi.restoreAllMocks();
});

describe("Locate Round 2 regressions (R1-R5, N1-N5)", { timeout: 30_000 }, () => {
    test("R1 & N3: Certificate Revoke dialog does NOT claim linked keys are revoked, states keys remain unaffected, and labels button 'Revoke certificate'", async () => {
        vi.spyOn(wasm, "locate_ttlv_request").mockReturnValue({} as never);
        vi.spyOn(wasm, "parse_locate_ttlv_response").mockResolvedValue({
            UniqueIdentifier: ["cert-1"],
        } as never);
        vi.spyOn(utils, "getNoTTLVRequest").mockResolvedValue([{ object_id: "cert-1", state: "Active" }]);
        vi.spyOn(wasm, "get_attributes_ttlv_request").mockReturnValue({ uid: "cert-1" } as never);
        vi.spyOn(utils, "sendKmipRequest").mockResolvedValue('{"uid":"cert-1"}');
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockResolvedValue({
            object_type: "Certificate",
            state: "Active",
            public_key_id: "cert-pub-1",
        } as never);

        render(
            <AuthContext.Provider value={AUTH_CTX}>
                <MemoryRouter initialEntries={["/locate"]}>
                    <Locate />
                </MemoryRouter>
            </AuthContext.Provider>,
        );

        fireEvent.click(screen.getByTestId("submit-btn"));
        fireEvent.contextMenu(await screen.findByTestId("locate-uid-btn"));
        fireEvent.click(await screen.findByTestId("locate-ctx-revoke"));

        const confirmBtn = await screen.findByTestId("locate-confirm-revoke");
        expect(confirmBtn).toHaveTextContent(/Revoke certificate/i);
        expect(screen.queryByText(/also revokes linked key/i)).not.toBeInTheDocument();
        expect(screen.getByTestId("locate-revoke-cert-note")).toBeInTheDocument();
    });

    test("R2 & R3: returning to Locate refreshes rows from the server (picking up external state changes & new keys) and restores working Load more", async () => {
        let visitCount = 0;
        const firstBatchIds = Array.from({ length: 1000 }, (_, i) => `obj-${i}`);
        vi.spyOn(wasm, "locate_ttlv_request").mockImplementation((opts: unknown) => opts as never);
        vi.spyOn(wasm, "parse_locate_ttlv_response").mockImplementation(async (respStr: string) => {
            const req = JSON.parse(respStr) as { offset_items?: number };
            if ((req.offset_items ?? 0) > 0) {
                return { UniqueIdentifier: ["obj-1000", "obj-1001"] } as never;
            }
            visitCount += 1;
            return {
                UniqueIdentifier: visitCount === 1 ? firstBatchIds : ["obj-new", ...firstBatchIds],
            } as never;
        });
        vi.spyOn(utils, "getNoTTLVRequest").mockImplementation(async () => {
            return [
                ...(visitCount > 1 ? [{ object_id: "obj-new", state: "Active" }] : []),
                { object_id: "obj-0", state: visitCount > 1 ? "Compromised" : "Active" },
            ];
        });
        vi.spyOn(wasm, "get_attributes_ttlv_request").mockImplementation((uid: string) => ({ uid }) as never);
        vi.spyOn(utils, "sendKmipRequest").mockImplementation(async (req: object) => JSON.stringify(req));
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockImplementation(async (respStr: string) => {
            const { uid } = JSON.parse(respStr) as { uid?: string };
            return {
                object_type: "SymmetricKey",
                state: uid === "obj-0" && visitCount > 1 ? "Compromised" : "Active",
                cryptographic_algorithm: "AES",
                cryptographic_length: 256,
                key_format_type: "Raw",
            } as never;
        });

        const NavHarness: React.FC = () => {
            const navigate = useNavigate();
            return (
                <div>
                    <button type="button" data-testid="leave-locate" onClick={() => navigate("/other")}>
                        Leave
                    </button>
                    <Routes>
                        <Route path="/locate" element={<Locate />} />
                        <Route path="/other" element={<OtherPage />} />
                    </Routes>
                </div>
            );
        };

        render(
            <AuthContext.Provider value={AUTH_CTX}>
                <MemoryRouter initialEntries={["/locate"]}>
                    <NavHarness />
                </MemoryRouter>
            </AuthContext.Provider>,
        );

        fireEvent.click(screen.getByTestId("submit-btn"));
        await screen.findByTestId("locate-load-more");

        // Leave Locate, then come back -> R2: re-runs search, discovers obj-new and Compromised obj-0!
        fireEvent.click(screen.getByTestId("leave-locate"));
        fireEvent.click(await screen.findByTestId("return-to-locate"));

        expect(await screen.findByText("obj-new")).toBeInTheDocument();

        // R3: Load more works after returning (adds obj-1000 & obj-1001 -> 1003 objects)!
        fireEvent.click(await screen.findByTestId("locate-load-more"));
        await waitFor(() => {
            expect(screen.getByTestId("locate-count-summary")).toHaveTextContent(/1003/);
        });
    });

    test("R4 & R5: UID sort does not abort an active full enrich; cancelling shows incomplete warning + resume button; Load more enriches new rows when filter is active", async () => {
        const batch1 = Array.from({ length: 1000 }, (_, i) => `b1-${i}`);
        vi.spyOn(wasm, "locate_ttlv_request").mockImplementation((opts: unknown) => opts as never);
        vi.spyOn(wasm, "parse_locate_ttlv_response").mockImplementation(async (respStr: string) => {
            const req = JSON.parse(respStr) as { offset_items?: number };
            if ((req.offset_items ?? 0) > 0) {
                return { UniqueIdentifier: ["b2-priv-target"] } as never;
            }
            return { UniqueIdentifier: batch1 } as never;
        });
        vi.spyOn(utils, "getNoTTLVRequest").mockResolvedValue([]);
        vi.spyOn(wasm, "get_attributes_ttlv_request").mockImplementation((uid: string) => ({ op: "attr", uid }) as never);

        let delayAttrs = false;
        vi.spyOn(utils, "sendKmipRequest").mockImplementation(async (req: object) => {
            const r = req as { op?: string; uid?: string };
            if (r.op === "attr" && delayAttrs) {
                await new Promise((res) => setTimeout(res, 15));
            }
            return JSON.stringify(req);
        });
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockImplementation(async (respStr: string) => {
            const { uid } = JSON.parse(respStr) as { uid?: string };
            return {
                object_type: uid === "b2-priv-target" ? "PrivateKey" : "SymmetricKey",
                state: "Active",
                cryptographic_algorithm: uid === "b2-priv-target" ? "RSA" : "AES",
                cryptographic_length: 256,
                key_format_type: "Raw",
            } as never;
        });

        render(
            <AuthContext.Provider value={AUTH_CTX}>
                <MemoryRouter initialEntries={["/locate"]}>
                    <Locate />
                </MemoryRouter>
            </AuthContext.Provider>,
        );

        fireEvent.click(screen.getByTestId("submit-btn"));
        await screen.findByTestId("locate-load-more");

        // Slow down attributes, type filter "PrivateKey", sort by UID during loading (must NOT stop loading!), then Cancel midway -> R4 warning & resume button appear!
        delayAttrs = true;
        fireEvent.change(screen.getByTestId("locate-quick-filter"), { target: { value: "PrivateKey" } });
        expect(await screen.findByTestId("locate-enrich-progress")).toBeInTheDocument();

        // Click UID column header to sort by UID while full enrich is running: progress MUST stay active!
        const uidHeader = document.querySelector(".ant-table-thead th") as HTMLElement;
        fireEvent.click(uidHeader);
        expect(screen.getByTestId("locate-enrich-progress")).toBeInTheDocument();

        const cancelBtn = await screen.findByTestId("locate-cancel-enrich-btn");
        fireEvent.click(cancelBtn);

        expect(await screen.findByTestId("locate-incomplete-filter-warning")).toBeInTheDocument();
        expect(screen.getByTestId("locate-resume-enrich-btn")).toBeInTheDocument();

        // Resume and let it finish quickly, then click Load more while "PrivateKey" filter is STILL active -> R5 enriches b2-priv-target automatically!
        delayAttrs = false;
        fireEvent.click(screen.getByTestId("locate-resume-enrich-btn"));
        await waitFor(() => expect(screen.queryByTestId("locate-incomplete-filter-warning")).not.toBeInTheDocument(), {
            timeout: 15_000,
        });

        fireEvent.click(screen.getByTestId("locate-load-more"));
        expect(await screen.findByText("b2-priv-target")).toBeInTheDocument();
    });
});
