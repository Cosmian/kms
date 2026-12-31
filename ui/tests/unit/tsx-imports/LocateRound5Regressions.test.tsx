import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ConfigProvider } from "antd";
import React from "react";
import { MemoryRouter, Route, Routes, useNavigate } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import Locate from "../../../src/components/common/Locate";
import * as locateTypes from "../../../src/components/locate/locateTypes";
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

describe("Locate Round 5 regressions (U1, U2)", () => {
    test("U1: typing in the search form redraws neither LocateResultsTable nor LocateDetailPanel, while keeping unsubmitted edits across navigation", async () => {
        const ids = Array.from({ length: 4 }, (_, i) => `u1-${i}`);
        vi.spyOn(wasm, "locate_ttlv_request").mockImplementation((opts: unknown) => ({ ...(opts as object) }) as never);
        vi.spyOn(wasm, "parse_locate_ttlv_response").mockImplementation(async (respStr: string) => {
            const req = JSON.parse(respStr) as { public_key_id?: string };
            if (req.public_key_id === "unsubmitted-pk") {
                return { UniqueIdentifier: [] } as never;
            }
            return { UniqueIdentifier: ids } as never;
        });
        vi.spyOn(utils, "getNoTTLVRequest").mockResolvedValue(ids.map((id) => ({ object_id: id, state: "Pre-Active" })));
        vi.spyOn(wasm, "get_attributes_ttlv_request").mockImplementation((uid: string) => ({ uid }) as never);
        vi.spyOn(utils, "sendKmipRequest").mockImplementation(async (req: object) => JSON.stringify(req));
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockResolvedValue({
            object_type: "SymmetricKey",
            state: "Pre-Active",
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
            <ConfigProvider theme={{ hashed: false, token: { motion: false } }}>
                <AuthContext.Provider value={AUTH_CTX}>
                    <MemoryRouter initialEntries={["/locate"]}>
                        <Harness />
                    </MemoryRouter>
                </AuthContext.Provider>
            </ConfigProvider>,
        );

        fireEvent.click(screen.getByTestId("submit-btn"));
        await waitFor(() => expect(screen.queryAllByTestId("locate-cell-loading")).toHaveLength(0));

        // Open detail panel on u1-0 so both table and panel are mounted
        fireEvent.click(screen.getByText("u1-0"));
        expect(await screen.findByTestId("locate-panel-uid")).toHaveTextContent("u1-0");

        // Spy on stateTagColor (called on every LocateResultsTable row render and every LocateDetailPanel render)
        const tagColorSpy = vi.spyOn(locateTypes, "stateTagColor");
        tagColorSpy.mockClear();

        const pubKeyInput = document.querySelector("#publicKeyId") as HTMLInputElement;
        fireEvent.change(pubKeyInput, { target: { value: "u" } });
        fireEvent.change(pubKeyInput, { target: { value: "un" } });
        fireEvent.change(pubKeyInput, { target: { value: "unsubmitted-pk" } });

        // Zero redraws of either LocateResultsTable or LocateDetailPanel!
        expect(tagColorSpy).toHaveBeenCalledTimes(0);

        // Leave WITHOUT clicking anything else and return: draft edit stays in input, refresh still uses last submitted search!
        fireEvent.click(screen.getByTestId("go-away"));
        fireEvent.click(await screen.findByTestId("back-to-locate"));

        await waitFor(() => {
            expect(screen.getByTestId("locate-count-summary")).toHaveTextContent(/^4 Objects located/i);
            expect(screen.getByTestId("locate-panel-uid")).toHaveTextContent("u1-0");
        });
        expect((document.querySelector("#publicKeyId") as HTMLInputElement).value).toBe("unsubmitted-pk");
    });

    test("U2: clicking Load more while the return-refresh is still in flight shows loading immediately and loads the next batch once refresh finishes", async () => {
        const batch1 = Array.from({ length: 1000 }, (_, i) => `u2-b1-${i}`);
        const batch2 = Array.from({ length: 25 }, (_, i) => `u2-b2-${i}`);
        let interceptRestore = false;
        let resolveRestore!: (v: string) => void;

        vi.spyOn(wasm, "locate_ttlv_request").mockImplementation((opts: unknown) => ({ op: "locate", ...(opts as object) }) as never);
        vi.spyOn(wasm, "parse_locate_ttlv_response").mockImplementation(async (respStr: string) => {
            const req = JSON.parse(respStr) as { offset_items?: number };
            return { UniqueIdentifier: (req.offset_items ?? 0) > 0 ? batch2 : batch1 } as never;
        });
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
        await screen.findByTestId("locate-load-more");

        // Leave Locate, intercept the return-refresh, come back, and click Load more BEFORE refresh finishes!
        fireEvent.click(screen.getByTestId("go-away"));
        interceptRestore = true;
        fireEvent.click(await screen.findByTestId("back-to-locate"));

        const loadMoreBtn = await screen.findByTestId("locate-load-more");
        fireEvent.click(loadMoreBtn);

        // Button must immediately show loading feedback!
        expect(loadMoreBtn).toHaveClass("ant-btn-loading");

        // Once the return-refresh resolves, the queued Load more runs automatically without a second click -> 1025 objects!
        await act(async () => {
            resolveRestore(JSON.stringify({ offset_items: 0 }));
        });

        await waitFor(() => {
            expect(screen.getByTestId("locate-count-summary")).toHaveTextContent(/1025/);
        });
    });
});
