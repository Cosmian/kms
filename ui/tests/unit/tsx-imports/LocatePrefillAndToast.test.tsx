import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import React from "react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, test } from "vitest";
import AccessGrantForm from "../../../src/actions/Access/AccessGrant";
import AttributeModifyForm from "../../../src/actions/Attributes/AttributeModify";
import AttributeSetForm from "../../../src/actions/Attributes/AttributeSet";
import CertificateExportForm from "../../../src/actions/Certificates/CertificateExport";
import KeyExportForm from "../../../src/actions/Keys/KeysExport";
import { FormUpload } from "../../../src/components/common/FormUpload";
import HashMapDisplay from "../../../src/components/common/HashMapDisplay";
import { AuthContext } from "../../../src/contexts/AuthContextDef";
import "../../../src/i18n";

const AUTH_CTX = {
    serverUrl: "http://127.0.0.1:9998",
    setServerUrl: () => {},
    userId: "admin",
    setUserId: () => {},
    login: async () => {},
    logout: async () => {},
};

function renderWithLocationState(ui: React.ReactElement, pathname: string, uid: string) {
    return render(
        <AuthContext.Provider value={AUTH_CTX}>
            <MemoryRouter initialEntries={[{ pathname, state: { uid } }]}>{ui}</MemoryRouter>
        </AuthContext.Provider>,
    );
}

describe("F17 & F25 — Target form UID prefill and React 19 message.useMessage toasts", () => {
    test("F17: prefills UID from router location.state.uid across Set/Modify Attribute, Access Grant, and Export pages", async () => {
        const u1 = renderWithLocationState(<AttributeSetForm />, "/attributes/set", "uid-attr-set");
        await waitFor(() => expect(screen.getByDisplayValue("uid-attr-set")).toBeInTheDocument());
        u1.unmount();

        const u2 = renderWithLocationState(<AttributeModifyForm />, "/attributes/modify", "uid-attr-mod");
        await waitFor(() => expect(screen.getByDisplayValue("uid-attr-mod")).toBeInTheDocument());
        u2.unmount();

        const u3 = renderWithLocationState(<AccessGrantForm />, "/access-rights/grant", "uid-access-grant");
        await waitFor(() => expect(screen.getByDisplayValue("uid-access-grant")).toBeInTheDocument());
        u3.unmount();

        const u4 = renderWithLocationState(<KeyExportForm key_type="symmetric" />, "/sym/keys/export", "uid-key-export");
        await waitFor(() => expect(screen.getByDisplayValue("uid-key-export")).toBeInTheDocument());
        u4.unmount();

        const u5 = renderWithLocationState(<CertificateExportForm />, "/certificates/certs/export", "uid-cert-export");
        await waitFor(() => expect(screen.getByDisplayValue("uid-cert-export")).toBeInTheDocument());
        u5.unmount();
    });

    test("F25: FormUpload oversized error and HashMapDisplay copy toast render via message.useMessage() on React 19", async () => {
        const u1 = render(
            <FormUpload data-testid="form-upload-input" showUploadList={false}>
                <span>Upload</span>
            </FormUpload>,
        );
        const hugeFile = new File([new Uint8Array([1])], "huge.bin");
        Object.defineProperty(hugeFile, "size", { value: 35 * 1024 * 1024 });
        fireEvent.change(screen.getByTestId("form-upload-input"), { target: { files: [hugeFile] } });
        expect(await screen.findByText(/too large/i)).toBeInTheDocument();
        u1.unmount();

        render(<HashMapDisplay data={new Map([["ObjectType", "SymmetricKey"]])} />);
        fireEvent.click(screen.getByRole("button"));
        expect(await screen.findByText(/copied/i)).toBeInTheDocument();
    });
});
