import { screen } from "@testing-library/react";
import React from "react";
import { expect, test } from "vitest";

import Footer, { type HsmInstanceStatus } from "../../../src/components/layout/Footer";
import { smokeRender } from "../test-utils";

test("renders Footer without HSM link when no HSM is configured", () => {
    smokeRender(React.createElement(Footer, { version: "test-version" }));
    expect(screen.getByText(/KMS Server Version:/i)).toBeInTheDocument();
    expect(screen.queryByTestId("footer-hsm")).not.toBeInTheDocument();
});

test("renders Footer HSM link with configured instance and slot counts without a misleading health dot", () => {
    const hsmInstances: HsmInstanceStatus[] = [
        {
            prefix: "hsm::proteccio_0",
            model: "Proteccio",
            slots: [
                { slot_id: 0, accessible: true },
                { slot_id: 1, accessible: true },
            ],
        },
        {
            prefix: "hsm::softhsm2_1",
            model: "SoftHSM2",
            slots: [{ slot_id: 2, accessible: false }],
        },
    ];
    smokeRender(React.createElement(Footer, { version: "5.30.0", hsmInstances }));
    const link = screen.getByTestId("footer-hsm");
    expect(link).toHaveAttribute("href", "/hsm-status");
    expect(link).toHaveTextContent("HSM: 2 (3 slots)");
    expect(link.textContent).not.toMatch(/[🟢🟡🔴]/u);
});

test("uses singular slot label when one slot is configured", () => {
    const hsmInstances: HsmInstanceStatus[] = [
        {
            prefix: "hsm",
            model: "SoftHSM2",
            slots: [{ slot_id: 0, accessible: true }],
        },
    ];
    smokeRender(React.createElement(Footer, { version: "5.30.0", hsmInstances }));
    expect(screen.getByTestId("footer-hsm")).toHaveTextContent("HSM: 1 (1 slot)");
    expect(screen.queryByTestId("footer-hsm-preview")).not.toBeInTheDocument();
});

test("renders a non-clickable fictitious HSM preview only during the tour when no real HSM is configured", () => {
    const { unmount } = smokeRender(React.createElement(Footer, { version: "5.30.0", showTourHsmPreview: true }));
    const preview = screen.getByTestId("footer-hsm-preview");
    expect(preview.tagName).toBe("SPAN");
    expect(preview).toHaveTextContent("HSM: 1 (2 slots) — example");
    expect(screen.queryByTestId("footer-hsm")).not.toBeInTheDocument();
    unmount();

    const hsmInstances: HsmInstanceStatus[] = [{ prefix: "hsm", model: "SoftHSM2", slots: [{ slot_id: 0, accessible: true }] }];
    smokeRender(React.createElement(Footer, { version: "5.30.0", hsmInstances, showTourHsmPreview: true }));
    expect(screen.getByTestId("footer-hsm")).toBeInTheDocument();
    expect(screen.queryByTestId("footer-hsm-preview")).not.toBeInTheDocument();
});
