import { screen } from "@testing-library/react";
import React from "react";
import { expect, test } from "vitest";

import CertificateExpiry from "../../../src/actions/Certificates/CertificateExpiry";
import { smokeRender } from "../test-utils";

test("renders CertificateExpiry", () => {
    smokeRender(React.createElement(CertificateExpiry));
    expect(screen.getByRole("heading", { name: "Certificate expiry" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "List certificates" })).toBeInTheDocument();
});
