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

test("renders Footer HSM link with green marker when all slots are accessible", () => {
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
            slots: [{ slot_id: 2, accessible: true }],
        },
    ];
    smokeRender(React.createElement(Footer, { version: "5.30.0", hsmInstances }));
    const link = screen.getByTestId("footer-hsm");
    expect(link).toHaveAttribute("href", "/hsm-status");
    expect(link).toHaveTextContent("🟢");
    expect(link).toHaveTextContent("HSM: 2 (3 slots)");
});

test("renders Footer HSM link with yellow marker when only some slots are accessible", () => {
    const hsmInstances: HsmInstanceStatus[] = [
        {
            prefix: "hsm",
            model: "SoftHSM2",
            slots: [
                { slot_id: 0, accessible: true },
                { slot_id: 1, accessible: false },
            ],
        },
    ];
    smokeRender(React.createElement(Footer, { version: "5.30.0", hsmInstances }));
    const link = screen.getByTestId("footer-hsm");
    expect(link).toHaveTextContent("🟡");
    expect(link).toHaveTextContent("HSM: 1 (1/2 slots)");
});

test("renders Footer HSM link with red marker when no slot is accessible", () => {
    const hsmInstances: HsmInstanceStatus[] = [
        {
            prefix: "hsm",
            model: "SoftHSM2",
            slots: [{ slot_id: 0, accessible: false }],
        },
    ];
    smokeRender(React.createElement(Footer, { version: "5.30.0", hsmInstances }));
    const link = screen.getByTestId("footer-hsm");
    expect(link).toHaveTextContent("🔴");
    expect(link).toHaveTextContent("HSM: 1 (0/1 slots)");
});
