import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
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

const DummyTargetPage: React.FC = () => {
    const navigate = useNavigate();
    return (
        <button type="button" data-testid="go-back-btn" onClick={() => navigate(-1)}>
            Back
        </button>
    );
};

afterEach(() => {
    vi.restoreAllMocks();
});

describe("Locate layout, keyboard, progressive filter, and session regressions (F4-F6, F18-F21)", { timeout: 30_000 }, () => {
    test("F4 & F20: UID is a keyboard-focusable button opening the panel and Shift+F10 opens context menu; Escape inside an input does NOT close the panel", async () => {
        vi.spyOn(wasm, "locate_ttlv_request").mockReturnValue({} as never);
        vi.spyOn(wasm, "parse_locate_ttlv_response").mockResolvedValue({
            UniqueIdentifier: ["kbd-key-1"],
        } as never);
        vi.spyOn(utils, "getNoTTLVRequest").mockResolvedValue([{ object_id: "kbd-key-1", state: "Active" }]);
        vi.spyOn(wasm, "get_attributes_ttlv_request").mockReturnValue({ uid: "kbd-key-1" } as never);
        vi.spyOn(utils, "sendKmipRequest").mockResolvedValue("{}");
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockResolvedValue({
            object_type: "SymmetricKey",
            state: "Active",
            cryptographic_algorithm: "AES",
            cryptographic_length: 256,
            key_format_type: "Raw",
        } as never);

        render(
            <AuthContext.Provider value={AUTH_CTX}>
                <MemoryRouter initialEntries={["/locate"]}>
                    <Locate />
                </MemoryRouter>
            </AuthContext.Provider>,
        );

        fireEvent.click(screen.getByTestId("submit-btn"));

        // F4: UID cell contains a real focusable <button>
        const uidBtn = await screen.findByTestId("locate-uid-btn");
        expect(uidBtn.tagName).toBe("BUTTON");
        fireEvent.click(uidBtn);
        expect(await screen.findByTestId("locate-detail-panel")).toBeInTheDocument();

        // F20: Pressing Escape while focused inside an input must NOT close the panel
        const quickInput = screen.getByTestId("locate-quick-filter");
        quickInput.focus();
        fireEvent.keyDown(quickInput, { key: "Escape", bubbles: true });
        expect(screen.getByTestId("locate-detail-panel")).toBeInTheDocument();

        // F4: Shift+F10 on the UID button opens the context menu
        fireEvent.keyDown(uidBtn, { key: "F10", shiftKey: true });
        expect(await screen.findByTestId("locate-ctx-attributes")).toBeInTheDocument();
    });

    test("F6: typing in quick filter loads missing details beyond page 1 and displays 'x of y objects'", async () => {
        // 60 keys total; key #55 (page 2, unenriched initially) is the ONLY 192-bit key!
        const allIds = Array.from({ length: 60 }, (_, i) => `k-${String(i + 1).padStart(2, "0")}`);
        vi.spyOn(wasm, "locate_ttlv_request").mockReturnValue({} as never);
        vi.spyOn(wasm, "parse_locate_ttlv_response").mockResolvedValue({
            UniqueIdentifier: allIds,
        } as never);
        vi.spyOn(utils, "getNoTTLVRequest").mockResolvedValue(allIds.map((id) => ({ object_id: id, state: "Active" })));
        vi.spyOn(wasm, "get_attributes_ttlv_request").mockImplementation((uid: string) => ({ uid }) as never);
        vi.spyOn(utils, "sendKmipRequest").mockImplementation(async (req: object) => JSON.stringify(req));
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockImplementation(async (respStr: string) => {
            const { uid } = JSON.parse(respStr) as { uid?: string };
            return {
                object_type: "SymmetricKey",
                state: "Active",
                cryptographic_algorithm: "AES",
                cryptographic_length: uid === "k-55" ? 192 : 256,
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
        await screen.findAllByTestId("locate-uid-btn");

        // Filter for "192": must enrich rows beyond page 1, find k-55, and show "1 of 60"
        await act(async () => {
            fireEvent.change(screen.getByTestId("locate-quick-filter"), { target: { value: "192" } });
        });

        expect(await screen.findByText("k-55")).toBeInTheDocument();
        expect(screen.getByTestId("locate-count-summary")).toHaveTextContent(/1 of 60/i);
    });

    test("F18 & F19: navigating to Set Attribute and pressing Back restores loaded search & open key in memory; actions do not scroll to top", async () => {
        const scrollSpy = vi.spyOn(HTMLElement.prototype, "scrollIntoView").mockImplementation(() => {});
        vi.spyOn(wasm, "locate_ttlv_request").mockReturnValue({} as never);
        vi.spyOn(wasm, "parse_locate_ttlv_response").mockResolvedValue({
            UniqueIdentifier: ["persist-mem-1"],
        } as never);
        vi.spyOn(utils, "getNoTTLVRequest").mockResolvedValue([{ object_id: "persist-mem-1", state: "Active" }]);
        vi.spyOn(wasm, "get_attributes_ttlv_request").mockReturnValue({ uid: "persist-mem-1" } as never);
        vi.spyOn(wasm, "archive_ttlv_request").mockReturnValue({ op: "archive" } as never);
        vi.spyOn(utils, "sendKmipRequest").mockResolvedValue("{}");
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockResolvedValue({
            object_type: "SymmetricKey",
            state: "Active",
            cryptographic_algorithm: "AES",
            cryptographic_length: 256,
            key_format_type: "Raw",
        } as never);

        render(
            <AuthContext.Provider value={AUTH_CTX}>
                <MemoryRouter initialEntries={["/locate"]}>
                    <Routes>
                        <Route path="/locate" element={<Locate />} />
                        <Route path="/attributes/set" element={<DummyTargetPage />} />
                    </Routes>
                </MemoryRouter>
            </AuthContext.Provider>,
        );

        fireEvent.click(screen.getByTestId("submit-btn"));
        const uidBtn = await screen.findByTestId("locate-uid-btn");
        fireEvent.click(uidBtn);
        expect(await screen.findByTestId("locate-detail-panel")).toBeInTheDocument();

        // F19: Archiving must NOT call scrollIntoView again!
        scrollSpy.mockClear();
        fireEvent.click(screen.getByTestId("locate-tab-lifecycle"));
        fireEvent.click(await screen.findByTestId("locate-action-archive"));
        await waitFor(() => expect(screen.getByTestId("locate-lifecycle-feedback")).toBeInTheDocument());
        expect(scrollSpy).not.toHaveBeenCalled();

        // F18: Navigate to /attributes/set from Attributes tab, then Back -> results and open key are restored!
        fireEvent.click(screen.getByTestId("locate-tab-attributes"));
        fireEvent.click(await screen.findByRole("button", { name: /Set attribute/i }));
        fireEvent.click(await screen.findByTestId("go-back-btn"));

        expect(await screen.findByTestId("locate-panel-uid")).toHaveTextContent("persist-mem-1");
    });
});
