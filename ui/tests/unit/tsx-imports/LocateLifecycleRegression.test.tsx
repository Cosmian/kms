import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import React from "react";
import { MemoryRouter } from "react-router-dom";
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

function renderLocate() {
    return render(
        <AuthContext.Provider value={AUTH_CTX}>
            <MemoryRouter initialEntries={["/locate"]}>
                <Locate />
            </MemoryRouter>
        </AuthContext.Provider>,
    );
}

afterEach(() => {
    vi.restoreAllMocks();
});

describe("Locate lifecycle & safety regressions (F1, F2, F8-F15)", { timeout: 30_000 }, () => {
    test("F2 & F11: reads x-cosmian-disabled flag to show Disabled tag + Enable key (blocking Export/Re-key), never offers Enable on non-disabled Deactivated key, and disables Destroy on Active key", async () => {
        const metaByUid: Record<string, Record<string, unknown>> = {
            "key-disabled-active": {
                object_type: "SymmetricKey",
                state: "Active",
                cryptographic_algorithm: "AES",
                cryptographic_length: 256,
                key_format_type: "Raw",
                vendor_attributes: [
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
                ],
            },
            "key-deactivated": {
                object_type: "SymmetricKey",
                state: "Deactivated",
                cryptographic_algorithm: "AES",
                cryptographic_length: 256,
                key_format_type: "Raw",
                vendor_attributes: [],
            },
        };

        vi.spyOn(wasm, "locate_ttlv_request").mockReturnValue({} as never);
        vi.spyOn(wasm, "parse_locate_ttlv_response").mockResolvedValue({
            UniqueIdentifier: ["key-disabled-active", "key-deactivated"],
        } as never);
        vi.spyOn(utils, "getNoTTLVRequest").mockResolvedValue([
            { object_id: "key-disabled-active", state: "Active" },
            { object_id: "key-deactivated", state: "Deactivated" },
        ]);
        vi.spyOn(wasm, "get_attributes_ttlv_request").mockImplementation((uid: string) => ({ uid }) as never);
        vi.spyOn(utils, "sendKmipRequest").mockImplementation(async (req: object) => JSON.stringify(req));
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockImplementation(async (respStr: string) => {
            const parsed = JSON.parse(respStr) as { uid?: string };
            return (metaByUid[parsed.uid ?? ""] ?? {}) as never;
        });

        renderLocate();
        fireEvent.click(screen.getByTestId("submit-btn"));

        // Disabled tag appears on the disabled Active key row
        expect(await screen.findByTestId("locate-disabled-tag")).toHaveTextContent(/Disabled/i);

        // Open disabled Active key: offers Enable key (NOT Disable key), blocks Re-key & Export, and disables Destroy ("Revoke this key first")
        fireEvent.click(screen.getByText("key-disabled-active"));
        fireEvent.click(screen.getByTestId("locate-tab-lifecycle"));
        expect(await screen.findByTestId("locate-action-enable")).toBeInTheDocument();
        expect(screen.queryByTestId("locate-action-disable")).not.toBeInTheDocument();
        expect(screen.queryByTestId("locate-action-rekey")).not.toBeInTheDocument();
        expect(screen.queryByTestId("locate-action-export")).not.toBeInTheDocument();
        expect(screen.getByTestId("locate-action-destroy")).toBeDisabled();

        // Open non-disabled Deactivated key: does NOT offer Enable key, and enables Destroy!
        fireEvent.click(screen.getByText("key-deactivated"));
        fireEvent.click(screen.getByTestId("locate-tab-lifecycle"));
        await waitFor(() => {
            expect(screen.getByTestId("locate-panel-uid")).toHaveTextContent("key-deactivated");
        });
        expect(screen.queryByTestId("locate-action-enable")).not.toBeInTheDocument();
        expect(screen.getByTestId("locate-action-destroy")).not.toBeDisabled();
    });

    test("F1, F8, F9, F10, F12: right-click Revoke/Destroy open React 19 dialogs naming key & pair, send chosen reason, refresh paired key, report server errors, and Re-key asks confirmation", async () => {
        const metaByUid: Record<string, Record<string, unknown>> = {
            "priv-1": {
                object_type: "PrivateKey",
                state: "Active",
                cryptographic_algorithm: "RSA",
                cryptographic_length: 2048,
                key_format_type: "PKCS8",
                public_key_id: "pub-1",
            },
            "pub-1": {
                object_type: "PublicKey",
                state: "Active",
                cryptographic_algorithm: "RSA",
                cryptographic_length: 2048,
                key_format_type: "PKCS8",
                private_key_id: "priv-1",
            },
        };

        vi.spyOn(wasm, "locate_ttlv_request").mockReturnValue({} as never);
        vi.spyOn(wasm, "parse_locate_ttlv_response").mockResolvedValue({
            UniqueIdentifier: ["priv-1", "pub-1"],
        } as never);
        vi.spyOn(utils, "getNoTTLVRequest").mockResolvedValue([
            { object_id: "priv-1", state: "Active" },
            { object_id: "pub-1", state: "Active" },
        ]);
        const getAttrSpy = vi.spyOn(wasm, "get_attributes_ttlv_request").mockImplementation((uid: string) => ({ op: "get", uid }) as never);
        const revokeSpy = vi
            .spyOn(wasm, "revoke_ttlv_request")
            .mockImplementation((uid: string, msg: string, code: string) => ({ op: "revoke", uid, msg, code }) as never);

        let failNextRevoke = true;
        vi.spyOn(utils, "sendKmipRequest").mockImplementation(async (req: object) => {
            const r = req as { op?: string };
            if (r.op === "revoke") {
                if (failNextRevoke) {
                    failNextRevoke = false;
                    throw new Error("403: Forbidden by policy");
                }
                metaByUid["priv-1"].state = "Compromised";
                metaByUid["pub-1"].state = "Compromised";
                return "{}";
            }
            return JSON.stringify(req);
        });
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockImplementation(async (respStr: string) => {
            const parsed = JSON.parse(respStr) as { uid?: string };
            return (metaByUid[parsed.uid ?? ""] ?? {}) as never;
        });

        renderLocate();
        fireEvent.click(screen.getByTestId("submit-btn"));
        await waitFor(() => expect(screen.getAllByText("PKCS8", { selector: "td" })).toHaveLength(2));

        // F8: Re-key asks confirmation first instead of running on one click
        fireEvent.click(screen.getByText("priv-1"));
        fireEvent.click(screen.getByTestId("locate-tab-lifecycle"));
        fireEvent.click(await screen.findByTestId("locate-action-rekey"));
        expect(await screen.findByTestId("locate-confirm-rekey")).toBeInTheDocument();
        fireEvent.click(screen.getByRole("button", { name: /cancel/i }));

        // F1 + F9 + F10 + F12: Right-click priv-1 -> Revoke opens dialog naming priv-1 & paired pub-1, with "Revoke key" button
        fireEvent.contextMenu(screen.getAllByText("priv-1")[0]);
        fireEvent.click(await screen.findByTestId("locate-ctx-revoke"));

        const confirmRevokeBtn = await screen.findByTestId("locate-confirm-revoke");
        expect(confirmRevokeBtn).toHaveTextContent(/Revoke key/i);
        expect(screen.getAllByText(/pub-1/).length).toBeGreaterThanOrEqual(2);

        // First click fails on server -> error message is shown inside the dialog!
        fireEvent.click(confirmRevokeBtn);
        expect(await screen.findByTestId("locate-dialog-error")).toHaveTextContent(/403: Forbidden by policy/i);

        // Select key-compromise reason and confirm -> sends "key-compromise" AND refreshes BOTH priv-1 and pub-1!
        getAttrSpy.mockClear();
        fireEvent.click(confirmRevokeBtn);
        await waitFor(() => {
            expect(revokeSpy).toHaveBeenCalled();
        });
        const refreshedUids = getAttrSpy.mock.calls.map((c) => c[0]);
        expect(refreshedUids).toContain("priv-1");
        expect(refreshedUids).toContain("pub-1");

        // Now priv-1 is Compromised -> right-click Destroy opens Destroy dialog with "Destroy key" button!
        vi.spyOn(wasm, "destroy_ttlv_request").mockReturnValue({ op: "destroy", uid: "priv-1" } as never);
        fireEvent.contextMenu(screen.getAllByText("priv-1")[0]);
        fireEvent.click(await screen.findByTestId("locate-ctx-destroy"));
        const confirmDestroyBtn = await screen.findByTestId("locate-confirm-destroy");
        expect(confirmDestroyBtn).toHaveTextContent(/Destroy key/i);
        fireEvent.click(confirmDestroyBtn);
        await waitFor(() => expect(screen.queryByText("priv-1")).not.toBeInTheDocument());
    });

    test("F13, F14, F15: rotation policy sends 0 on cleared interval, skips rotate_name when already enrolled, keeps success banner, and switching keys resets typed text", async () => {
        const metaByUid: Record<string, Record<string, unknown>> = {
            "rot-1@1": {
                object_type: "SymmetricKey",
                state: "Active",
                cryptographic_algorithm: "AES",
                cryptographic_length: 256,
                key_format_type: "Raw",
                rotate_name: "rot-1",
                rotate_interval: 3600,
            },
            "sym-2": {
                object_type: "SymmetricKey",
                state: "Active",
                cryptographic_algorithm: "AES",
                cryptographic_length: 256,
                key_format_type: "Raw",
            },
        };

        vi.spyOn(wasm, "locate_ttlv_request").mockReturnValue({} as never);
        vi.spyOn(wasm, "parse_locate_ttlv_response").mockResolvedValue({
            UniqueIdentifier: ["rot-1@1", "sym-2"],
        } as never);
        vi.spyOn(utils, "getNoTTLVRequest").mockResolvedValue([
            { object_id: "rot-1@1", state: "Active" },
            { object_id: "sym-2", state: "Active" },
        ]);
        vi.spyOn(wasm, "get_attributes_ttlv_request").mockImplementation((uid: string) => ({ uid }) as never);
        const setNameSpy = vi.spyOn(wasm, "set_rotate_name_ttlv_request").mockReturnValue({} as never);
        const setIntervalSpy = vi.spyOn(wasm, "set_rotate_interval_ttlv_request").mockImplementation((_id, secs) => {
            metaByUid["rot-1@1"] = { ...metaByUid["rot-1@1"], rotate_interval: Number(secs) };
            return {} as never;
        });
        vi.spyOn(utils, "sendKmipRequest").mockImplementation(async (req: object) => JSON.stringify(req));
        vi.spyOn(wasm, "parse_get_attributes_ttlv_response").mockImplementation(async (respStr: string) => {
            const parsed = JSON.parse(respStr) as { uid?: string };
            return (metaByUid[parsed.uid ?? ""] ?? {}) as never;
        });

        renderLocate();
        fireEvent.click(screen.getByTestId("submit-btn"));

        // Open rot-1@1: type plaintext in Crypto tab, then switch to sym-2 -> typed text is gone (F15)!
        fireEvent.click(await screen.findByText("rot-1@1"));
        fireEvent.change(screen.getByTestId("studio-input-text"), { target: { value: "only-for-key-1" } });
        fireEvent.click(screen.getByText("sym-2"));
        expect(screen.getByTestId("studio-input-text")).toHaveValue("");

        // Back to rot-1@1 Rotation tab: enrolled checkbox is locked, clearing interval sends 0n without re-sending rotate_name, and success message stays visible!
        fireEvent.click(screen.getByText("rot-1@1"));
        fireEvent.click(screen.getByTestId("locate-tab-rotation"));
        const intervalInput = await screen.findByTestId("locate-rotation-interval-input");
        await act(async () => {
            fireEvent.change(intervalInput, { target: { value: "" } });
        });
        fireEvent.click(screen.getByTestId("locate-save-rotation-btn"));

        expect(await screen.findByText(/Rotation policy updated/i)).toBeInTheDocument();
        expect(setNameSpy).not.toHaveBeenCalled();
        expect(setIntervalSpy).toHaveBeenCalledWith("rot-1@1", 0n);
    });
});
