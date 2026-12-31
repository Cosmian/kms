import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { ConfigProvider } from "antd";
import React from "react";
import { MemoryRouter, Route, Routes, useNavigate } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import Locate from "../../../src/components/common/Locate";
import { AuthContext } from "../../../src/contexts/AuthContextDef";
import "../../../src/i18n";
import { setLocateSessionCache } from "../../../src/utils/locateColumns";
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

const getOpenFilterDropdown = async (): Promise<HTMLElement> => {
    let el: HTMLElement | null = null;
    await waitFor(() => {
        el = document.querySelector<HTMLElement>(".ant-table-filter-dropdown");
        expect(el).not.toBeNull();
    });
    return el!;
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

describe("Locate Round 3 regressions (R7, S1, S2, S3)", () => {
    test("R7: column filter applied before details load updates count reactively once loading finishes, and composes accurately with quick filter", async () => {
        // 55 objects: 7 PrivateKeys (5 on page 1, 2 on page 2), 48 SymmetricKeys (20 of which are 192-bit, rest 256-bit)
        const allIds = Array.from({ length: 55 }, (_, i) => `item-${i}`);
        vi.spyOn(wasm, "get_object_types").mockReturnValue([
            { value: "SymmetricKey", label: "SymmetricKey" },
            { value: "PrivateKey", label: "PrivateKey" },
        ] as never);
        vi.spyOn(wasm, "locate_ttlv_request").mockReturnValue({} as never);
        vi.spyOn(wasm, "parse_locate_ttlv_response").mockResolvedValue({ UniqueIdentifier: allIds } as never);
        vi.spyOn(utils, "getNoTTLVRequest").mockResolvedValue(allIds.map((id) => ({ object_id: id, state: "Active" })));
        vi.spyOn(wasm, "get_attributes_ttlv_request").mockImplementation((uid: string) => ({ op: "attr", uid }) as never);

        const gateResolvers: Array<() => void> = [];
        let gatePage2 = true;
        vi.spyOn(utils, "sendKmipRequest").mockImplementation(async (req: object) => {
            const r = req as { op?: string; uid?: string };
            if (r.op === "attr" && gatePage2 && Number(r.uid?.split("-")[1]) >= 50) {
                await new Promise<void>((res) => {
                    gateResolvers.push(res);
                });
            }
            return JSON.stringify(req);
        });
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockImplementation(async (respStr: string) => {
            const { uid } = JSON.parse(respStr) as { uid?: string };
            const idx = Number(uid?.split("-")[1] ?? 0);
            const isPriv = idx < 5 || idx === 51 || idx === 53;
            return {
                object_type: isPriv ? "PrivateKey" : "SymmetricKey",
                state: "Active",
                cryptographic_algorithm: isPriv ? "RSA" : "AES",
                cryptographic_length: !isPriv && idx < 25 ? 192 : 256,
                key_format_type: "Raw",
            } as never;
        });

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
        await waitFor(() => expect(screen.getAllByText("PrivateKey").length).toBeGreaterThanOrEqual(5));

        // Open Type column filter and select PrivateKey while page 2 is still gated!
        const filterTriggers = document.querySelectorAll(".ant-table-filter-trigger");
        fireEvent.click(filterTriggers[0]);
        const dropdown1 = await getOpenFilterDropdown();
        fireEvent.click(within(dropdown1).getByText("PrivateKey"));
        fireEvent.click(within(dropdown1).getByText("OK"));

        // Initially 5 of 55 (page 2 still gated); now release page 2 without touching the table -> count MUST update to 7 of 55 automatically!
        gatePage2 = false;
        await act(async () => {
            gateResolvers.splice(0).forEach((resolve) => resolve());
        });
        await waitFor(() => {
            expect(screen.getByTestId("locate-count-summary")).toHaveTextContent("7 of 55 objects");
        });

        // Switch Type filter to SymmetricKey (48 keys), then type "192" in quick filter (20 keys: idx 5..24) -> count MUST be 20 of 55!
        fireEvent.click(filterTriggers[0]);
        const dropdown2 = await getOpenFilterDropdown();
        fireEvent.click(within(dropdown2).getByText("PrivateKey"));
        fireEvent.click(within(dropdown2).getByText("SymmetricKey"));
        fireEvent.click(within(dropdown2).getByText("OK"));
        await waitFor(() => expect(screen.getByTestId("locate-count-summary")).toHaveTextContent("48 of 55 objects"));

        fireEvent.change(screen.getByTestId("locate-quick-filter"), { target: { value: "192" } });
        await waitFor(() => {
            expect(screen.getByTestId("locate-count-summary")).toHaveTextContent("20 of 55 objects");
        });
    });

    test("S1: returning after Load more reloads all previously loaded batches, keeps open key on page 21, and enriches the restored page", async () => {
        const batch1 = Array.from({ length: 1000 }, (_, i) => `b1-${i}`);
        const batch2 = Array.from({ length: 10 }, (_, i) => `b2-${i}`);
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
                        <Routes>
                            <Route path="/locate" element={<Locate />} />
                            <Route path="/attributes/set" element={<OtherPage />} />
                        </Routes>
                    </MemoryRouter>
                </AuthContext.Provider>
            </ConfigProvider>,
        );

        fireEvent.click(screen.getByTestId("submit-btn"));
        fireEvent.click(await screen.findByTestId("locate-load-more"));
        await waitFor(() => expect(screen.getByTestId("locate-count-summary")).toHaveTextContent(/1010/));

        // Go to page 21 (where b2-0..b2-9 live) and open b2-5
        fireEvent.click(screen.getByTitle("21"));
        fireEvent.click(await screen.findByText("b2-5"));
        expect(await screen.findByTestId("locate-panel-uid")).toHaveTextContent("b2-5");

        // Navigate to /attributes/set and press Back -> both batches (1010), open key b2-5, and enriched page 21 MUST be restored!
        fireEvent.click(screen.getByTestId("locate-tab-attributes"));
        fireEvent.click(await screen.findByText(/Set attribute/i));
        fireEvent.click(await screen.findByTestId("back-to-locate"));

        await waitFor(() => {
            expect(screen.getByTestId("locate-count-summary")).toHaveTextContent(/1010/);
            expect(screen.getByTestId("locate-panel-uid")).toHaveTextContent("b2-5");
        });
        await waitFor(() => {
            expect(screen.queryAllByTestId("locate-cell-loading")).toHaveLength(0);
        });
    });

    test("S3: slow Load more preserves concurrent row updates", async () => {
        const batch1 = Array.from({ length: 1000 }, (_, i) => `m-${i}`);
        let resolveSlowLoadMore!: (v: string) => void;
        let interceptNextLocate = false;

        vi.spyOn(wasm, "locate_ttlv_request").mockImplementation((opts: unknown) => ({ op: "locate", ...(opts as object) }) as never);
        vi.spyOn(wasm, "parse_locate_ttlv_response").mockImplementation(async (respStr: string) => {
            const req = JSON.parse(respStr) as { offset_items?: number };
            if ((req.offset_items ?? 0) > 0) {
                return { UniqueIdentifier: ["m-1000"] } as never;
            }
            return { UniqueIdentifier: batch1 } as never;
        });
        vi.spyOn(utils, "getNoTTLVRequest").mockResolvedValue([]);
        vi.spyOn(wasm, "get_attributes_ttlv_request").mockImplementation((uid: string) => ({ op: "attr", uid }) as never);
        let disabledM0 = false;
        vi.spyOn(utils, "postNoTTLVRequest").mockImplementation(async () => {
            disabledM0 = true;
            return {};
        });
        vi.spyOn(utils, "sendKmipRequest").mockImplementation(async (req: object) => {
            const r = req as { op?: string };
            if (r.op === "locate" && interceptNextLocate) {
                interceptNextLocate = false;
                return new Promise<string>((res) => {
                    resolveSlowLoadMore = res;
                });
            }
            return JSON.stringify(req);
        });
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockImplementation(async (respStr: string) => {
            const { uid } = JSON.parse(respStr) as { uid?: string };
            return {
                object_type: "SymmetricKey",
                state: "Active",
                cryptographic_algorithm: "AES",
                cryptographic_length: 256,
                key_format_type: "Raw",
                vendor_attributes:
                    uid === "m-0" && disabledM0
                        ? [
                              new Map<string, unknown>([
                                  ["AttributeName", "x-cosmian-disabled"],
                                  [
                                      "AttributeValue",
                                      new Map<string, unknown>([
                                          ["_t", "Boolean"],
                                          ["_c", true],
                                      ]),
                                  ],
                              ]),
                          ]
                        : [],
            } as never;
        });

        render(
            <FastProviders>
                <MemoryRouter initialEntries={["/locate"]}>
                    <Locate />
                </MemoryRouter>
            </FastProviders>,
        );

        fireEvent.click(screen.getByTestId("submit-btn"));
        await screen.findByTestId("locate-load-more");

        interceptNextLocate = true;
        fireEvent.click(screen.getByTestId("locate-load-more"));
        fireEvent.click(screen.getByText("m-0"));
        fireEvent.click(screen.getByTestId("locate-tab-lifecycle"));
        fireEvent.click(await screen.findByTestId("locate-action-disable"));
        expect(await screen.findByTestId("locate-disabled-tag")).toBeInTheDocument();

        await act(async () => {
            resolveSlowLoadMore(JSON.stringify({ offset_items: 1000 }));
        });
        await waitFor(() => expect(screen.getByTestId("locate-count-summary")).toHaveTextContent(/1001/));
        expect(screen.getByTestId("locate-disabled-tag")).toBeInTheDocument();
    });

    test("S2: slow return-refresh never overwrites a newer search", async () => {
        const batch1 = Array.from({ length: 10 }, (_, i) => `m-${i}`);
        let resolveSlowRestore!: (v: string) => void;
        let interceptNextLocate = false;
        let returnNarrowResults = false;

        vi.spyOn(wasm, "locate_ttlv_request").mockImplementation(
            (opts: unknown) => ({ op: "locate", narrow: returnNarrowResults, ...(opts as object) }) as never,
        );
        vi.spyOn(wasm, "parse_locate_ttlv_response").mockImplementation(async (respStr: string) => {
            const req = JSON.parse(respStr) as { narrow?: boolean };
            return { UniqueIdentifier: req.narrow ? ["narrow-1"] : batch1 } as never;
        });
        vi.spyOn(utils, "getNoTTLVRequest").mockResolvedValue([]);
        vi.spyOn(wasm, "get_attributes_ttlv_request").mockImplementation((uid: string) => ({ op: "attr", uid }) as never);
        vi.spyOn(utils, "sendKmipRequest").mockImplementation(async (req: object) => {
            const r = req as { op?: string };
            if (r.op === "locate" && interceptNextLocate) {
                interceptNextLocate = false;
                return new Promise<string>((res) => {
                    resolveSlowRestore = res;
                });
            }
            return JSON.stringify(req);
        });
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockResolvedValue({
            object_type: "SymmetricKey",
            state: "Active",
            cryptographic_algorithm: "AES",
            cryptographic_length: 256,
            key_format_type: "Raw",
        } as never);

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
        await waitFor(() => expect(screen.getByTestId("locate-count-summary")).toHaveTextContent(/^10 Objects located/i));

        fireEvent.click(screen.getByTestId("go-away"));
        interceptNextLocate = true;
        fireEvent.click(await screen.findByTestId("back-to-locate"));

        returnNarrowResults = true;
        fireEvent.click(screen.getByTestId("submit-btn"));
        await waitFor(() => expect(screen.getByTestId("locate-count-summary")).toHaveTextContent(/^1 Object located/i));

        await act(async () => {
            resolveSlowRestore(JSON.stringify({}));
        });
        expect(screen.getByTestId("locate-count-summary")).toHaveTextContent(/^1 Object located/i);
    });
});
