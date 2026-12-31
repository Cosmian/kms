import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { ConfigProvider } from "antd";
import React from "react";
import { MemoryRouter, Route, Routes, useNavigate } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import Locate from "../../../src/components/common/Locate";
import { setLocateSessionCache } from "../../../src/utils/locateColumns";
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

const FastProviders: React.FC<{ children: React.ReactNode }> = ({ children }) => (
    <ConfigProvider theme={{ hashed: false, token: { motion: false } }}>
        <AuthContext.Provider value={AUTH_CTX}>{children}</AuthContext.Provider>
    </ConfigProvider>
);

const OtherPage: React.FC = () => {
    const navigate = useNavigate();
    return (
        <button type="button" data-testid="back-to-locate" onClick={() => navigate(-1)}>
            Back
        </button>
    );
};

beforeEach(() => {
    vi.spyOn(wasm, "get_crypto_algorithms").mockReturnValue([] as never);
    vi.spyOn(wasm, "get_key_format_types").mockReturnValue([] as never);
    vi.spyOn(wasm, "get_object_types").mockReturnValue([] as never);
    vi.spyOn(wasm, "get_object_states").mockReturnValue([] as never);
    vi.spyOn(wasm, "get_locate_enrich_attribute_keys").mockReturnValue([] as never);
});

afterEach(() => {
    setLocateSessionCache(null);
    vi.restoreAllMocks();
});

describe("Locate Round 4 regressions (T1, T2, T3, T4)", () => {
    test("T1: pressing Escape in a dialog opened from the detail panel restores focus to the panel button", async () => {
        vi.spyOn(wasm, "locate_ttlv_request").mockReturnValue({} as never);
        vi.spyOn(wasm, "parse_locate_ttlv_response").mockResolvedValue({ UniqueIdentifier: ["k-panel-1"] } as never);
        vi.spyOn(utils, "getNoTTLVRequest").mockResolvedValue([{ object_id: "k-panel-1", state: "Active" }]);
        vi.spyOn(wasm, "get_attributes_ttlv_request").mockImplementation((uid: string) => ({ uid }) as never);
        vi.spyOn(utils, "sendKmipRequest").mockImplementation(async (req: object) => JSON.stringify(req));
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockResolvedValue({
            object_type: "SymmetricKey",
            state: "Active",
            cryptographic_algorithm: "AES",
            cryptographic_length: 256,
            key_format_type: "Raw",
        } as never);

        render(
            <ConfigProvider theme={{ hashed: false, token: { motion: false } }}>
                <AuthContext.Provider value={AUTH_CTX}>
                    <MemoryRouter initialEntries={["/locate"]}>
                        <Locate />
                    </MemoryRouter>
                </AuthContext.Provider>
            </ConfigProvider>,
        );

        fireEvent.click(screen.getByTestId("submit-btn"));
        fireEvent.click(await screen.findByText("k-panel-1"));
        fireEvent.click(screen.getByTestId("locate-tab-lifecycle"));

        const revokeBtn = await screen.findByTestId("locate-action-revoke");
        revokeBtn.focus();
        fireEvent.click(revokeBtn);
        await waitFor(() => {
            expect(screen.getByTestId("locate-dialog-cancel")).toHaveFocus();
        });

        fireEvent.keyDown(window, { key: "Escape", code: "Escape" });
        await waitFor(() => {
            expect(revokeBtn).toHaveFocus();
        });
    });

    test("T2: sorting by UID and clicking Load more enriches the newly visible sorted rows on page 1", async () => {
        // Batch 1: z-0000..z-0999; Batch 2: a-00..a-49 (sort BEFORE z-* in ascending UID order!)
        const batch1 = Array.from({ length: 1000 }, (_, i) => `z-${String(i).padStart(4, "0")}`);
        const batch2 = Array.from({ length: 50 }, (_, i) => `a-${String(i).padStart(2, "0")}`);

        vi.spyOn(wasm, "locate_ttlv_request").mockImplementation((opts: unknown) => opts as never);
        vi.spyOn(wasm, "parse_locate_ttlv_response").mockImplementation(async (respStr: string) => {
            const req = JSON.parse(respStr) as { offset_items?: number };
            return { UniqueIdentifier: (req.offset_items ?? 0) > 0 ? batch2 : batch1 } as never;
        });
        vi.spyOn(utils, "getNoTTLVRequest").mockResolvedValue([]);
        vi.spyOn(wasm, "get_attributes_ttlv_request").mockImplementation((uid: string) => ({ uid }) as never);
        vi.spyOn(utils, "sendKmipRequest").mockImplementation(async (req: object) => JSON.stringify(req));
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockResolvedValue({
            object_type: "SymmetricKey",
            state: "Active",
            cryptographic_algorithm: "AES",
            cryptographic_length: 256,
            key_format_type: "Raw",
        } as never);

        render(
            <ConfigProvider theme={{ hashed: false, token: { motion: false } }}>
                <AuthContext.Provider value={AUTH_CTX}>
                    <MemoryRouter initialEntries={["/locate"]}>
                        <Locate />
                    </MemoryRouter>
                </AuthContext.Provider>
            </ConfigProvider>,
        );

        fireEvent.click(screen.getByTestId("submit-btn"));
        await screen.findByTestId("locate-load-more");
        await waitFor(() => expect(screen.queryAllByTestId("locate-cell-loading")).toHaveLength(0));

        // Sort ascending by UID, then click Load more -> a-00..a-49 move to page 1 and MUST have their details loaded!
        const uidHeader = document.querySelector("th.ant-table-column-has-sorters") as HTMLElement;
        fireEvent.click(uidHeader);
        fireEvent.click(screen.getByTestId("locate-load-more"));

        expect(await screen.findByText("a-00")).toBeInTheDocument();
        await waitFor(() => {
            expect(screen.queryAllByTestId("locate-cell-loading")).toHaveLength(0);
        });
    });

    test("T3: page changes and filters applied while return-refresh is in flight are preserved when refresh finishes", async () => {
        const allIds = Array.from({ length: 105 }, (_, i) => `r-${String(i).padStart(3, "0")}`);
        let interceptRestore = false;
        let resolveRestore!: (v: string) => void;

        vi.spyOn(wasm, "get_object_types").mockReturnValue([
            { value: "SymmetricKey", label: "SymmetricKey" },
            { value: "PrivateKey", label: "PrivateKey" },
        ] as never);
        vi.spyOn(wasm, "locate_ttlv_request").mockImplementation((opts: unknown) => ({ op: "locate", ...(opts as object) }) as never);
        vi.spyOn(wasm, "parse_locate_ttlv_response").mockResolvedValue({ UniqueIdentifier: allIds } as never);
        vi.spyOn(utils, "getNoTTLVRequest").mockResolvedValue([]);
        vi.spyOn(wasm, "get_attributes_ttlv_request").mockImplementation((uid: string) => ({ op: "attr", uid }) as never);
        vi.spyOn(utils, "sendKmipRequest").mockImplementation(async (req: object) => {
            const r = req as { op?: string };
            if (r.op === "locate" && interceptRestore) {
                interceptRestore = false;
                return new Promise<string>((res) => {
                    resolveRestore = res;
                });
            }
            return JSON.stringify(req);
        });
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockImplementation(async (respStr: string) => {
            const { uid } = JSON.parse(respStr) as { uid?: string };
            const idx = Number(uid?.split("-")[1] ?? 0);
            // 5 PrivateKeys on page 1 (0..4) and 5 PrivateKeys on page 3 (100..104) = 10 total!
            const isPriv = idx < 5 || (idx >= 100 && idx < 105);
            return {
                object_type: isPriv ? "PrivateKey" : "SymmetricKey",
                state: "Active",
                cryptographic_algorithm: isPriv ? "RSA" : "AES",
                cryptographic_length: 256,
                key_format_type: "Raw",
            } as never;
        });

        const Harness: React.FC = () => {
            const navigate = useNavigate();
            return (
                <div>
                    <button type="button" data-testid="go-away" onClick={() => navigate("/other")}>
                        Away
                    </button>
                    <Routes>
                        <Route path="/locate" element={<Locate />} />
                        <Route path="/other" element={<OtherPage />} />
                    </Routes>
                </div>
            );
        };

        render(
            <FastProviders>
                <MemoryRouter initialEntries={["/locate"]}>
                    <Harness />
                </MemoryRouter>
            </FastProviders>,
        );

        fireEvent.click(screen.getByTestId("submit-btn"));
        await waitFor(() => expect(screen.getByTestId("locate-count-summary")).toHaveTextContent(/105/));

        // Part A: Leave on page 1, come back while refresh is slow, click page 3 -> refresh MUST keep page 3 and enrich page 3!
        fireEvent.click(screen.getByTestId("go-away"));
        interceptRestore = true;
        fireEvent.click(await screen.findByTestId("back-to-locate"));

        fireEvent.click(screen.getByTitle("3"));
        expect(await screen.findByText("r-100")).toBeInTheDocument();

        await act(async () => {
            resolveRestore(JSON.stringify({}));
        });

        // Must NOT jump back to page 1; r-100 stays on screen and its cells finish loading!
        expect(screen.getByText("r-100")).toBeInTheDocument();
        await waitFor(() => {
            expect(screen.queryAllByTestId("locate-cell-loading")).toHaveLength(0);
        });
    });

    test("T3b: column filter applied while return-refresh is in flight enriches all rows when refresh finishes", async () => {
        const allIds = Array.from({ length: 60 }, (_, i) => `r-${String(i).padStart(3, "0")}`);
        let interceptRestore = false;
        let resolveRestore!: (v: string) => void;

        vi.spyOn(wasm, "get_object_types").mockReturnValue([
            { value: "SymmetricKey", label: "SymmetricKey" },
            { value: "PrivateKey", label: "PrivateKey" },
        ] as never);
        vi.spyOn(wasm, "locate_ttlv_request").mockImplementation((opts: unknown) => ({ op: "locate", ...(opts as object) }) as never);
        vi.spyOn(wasm, "parse_locate_ttlv_response").mockResolvedValue({ UniqueIdentifier: allIds } as never);
        vi.spyOn(utils, "getNoTTLVRequest").mockResolvedValue([]);
        vi.spyOn(wasm, "get_attributes_ttlv_request").mockImplementation((uid: string) => ({ op: "attr", uid }) as never);
        vi.spyOn(utils, "sendKmipRequest").mockImplementation(async (req: object) => {
            const r = req as { op?: string };
            if (r.op === "locate" && interceptRestore) {
                interceptRestore = false;
                return new Promise<string>((res) => {
                    resolveRestore = res;
                });
            }
            return JSON.stringify(req);
        });
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockImplementation(async (respStr: string) => {
            const { uid } = JSON.parse(respStr) as { uid?: string };
            const idx = Number(uid?.split("-")[1] ?? 0);
            const isPriv = idx < 5 || (idx >= 50 && idx < 55);
            return {
                object_type: isPriv ? "PrivateKey" : "SymmetricKey",
                state: "Active",
                cryptographic_algorithm: isPriv ? "RSA" : "AES",
                cryptographic_length: 256,
                key_format_type: "Raw",
            } as never;
        });

        const Harness: React.FC = () => {
            const navigate = useNavigate();
            return (
                <div>
                    <button type="button" data-testid="go-away" onClick={() => navigate("/other")}>
                        Away
                    </button>
                    <Routes>
                        <Route path="/locate" element={<Locate />} />
                        <Route path="/other" element={<OtherPage />} />
                    </Routes>
                </div>
            );
        };

        render(
            <FastProviders>
                <MemoryRouter initialEntries={["/locate"]}>
                    <Harness />
                </MemoryRouter>
            </FastProviders>,
        );

        fireEvent.click(screen.getByTestId("submit-btn"));
        await waitFor(() => expect(screen.getByTestId("locate-count-summary")).toHaveTextContent(/60/));

        fireEvent.click(screen.getByTestId("go-away"));
        interceptRestore = true;
        fireEvent.click(await screen.findByTestId("back-to-locate"));

        const filterTriggers = document.querySelectorAll(".ant-table-filter-trigger");
        fireEvent.click(filterTriggers[0]);
        let filterDropdown: HTMLElement | null = null;
        await waitFor(() => {
            filterDropdown = document.querySelector<HTMLElement>(".ant-table-filter-dropdown");
            expect(filterDropdown).not.toBeNull();
        });
        fireEvent.click(within(filterDropdown!).getByText("PrivateKey"));
        fireEvent.click(within(filterDropdown!).getByText("OK"));

        await act(async () => {
            resolveRestore(JSON.stringify({}));
        });

        await waitFor(() => {
            expect(screen.getByTestId("locate-count-summary")).toHaveTextContent("10 of 60 objects");
        });
    });

    test("T4: unsubmitted form edits stay in the form on return without changing the refresh search criteria", async () => {
        const nineIds = Array.from({ length: 9 }, (_, i) => `tagkey-${i}`);
        let locateCalls = 0;
        vi.spyOn(wasm, "locate_ttlv_request").mockImplementation((opts: unknown) => {
            locateCalls += 1;
            return { ...(opts as object) } as never;
        });
        vi.spyOn(wasm, "parse_locate_ttlv_response").mockImplementation(async (respStr: string) => {
            const req = JSON.parse(respStr) as { cryptographic_length?: number | string };
            if (Number(req.cryptographic_length) === 9999) {
                return { UniqueIdentifier: [] } as never;
            }
            return { UniqueIdentifier: nineIds } as never;
        });
        vi.spyOn(utils, "getNoTTLVRequest").mockResolvedValue([]);
        vi.spyOn(wasm, "get_attributes_ttlv_request").mockImplementation((uid: string) => ({ uid }) as never);
        vi.spyOn(utils, "sendKmipRequest").mockImplementation(async (req: object) => JSON.stringify(req));
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockResolvedValue({
            object_type: "SymmetricKey",
            state: "Active",
            cryptographic_algorithm: "AES",
            cryptographic_length: 256,
            key_format_type: "Raw",
        } as never);

        render(
            <FastProviders>
                <MemoryRouter initialEntries={["/locate"]}>
                    <Routes>
                        <Route path="/locate" element={<Locate />} />
                        <Route path="/attributes/set" element={<OtherPage />} />
                    </Routes>
                </MemoryRouter>
            </FastProviders>,
        );

        // Run search (returns 9 objects), then edit Cryptographic Length to 9999 WITHOUT clicking Search!
        fireEvent.click(screen.getByTestId("submit-btn"));
        expect(await screen.findByText("tagkey-0")).toBeInTheDocument();

        const lenInput = document.querySelector("#cryptographicLength") as HTMLInputElement;
        fireEvent.change(lenInput, { target: { value: "9999" } });

        // Open tagkey-0, leave through "Set attribute", and press Back
        fireEvent.click(screen.getByText("tagkey-0"));
        fireEvent.click(screen.getByTestId("locate-tab-attributes"));
        fireEvent.click(await screen.findByText(/Set attribute/i));
        fireEvent.click(await screen.findByTestId("back-to-locate"));

        // Wait for the return-refresh (Locate call #2) to complete, then assert the 9 objects AND open key survived!
        await waitFor(() => expect(locateCalls).toBe(2));
        await act(async () => {});
        await waitFor(() => {
            expect(screen.getByTestId("locate-count-summary")).toHaveTextContent(/^9 Objects located/i);
            expect(screen.getByTestId("locate-panel-uid")).toHaveTextContent("tagkey-0");
        });
        expect((document.querySelector("#cryptographicLength") as HTMLInputElement).value).toBe("9999");
    });
});
