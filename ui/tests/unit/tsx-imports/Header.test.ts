import { screen } from "@testing-library/react";
import React from "react";
import { expect, test } from "vitest";

import Header from "../../../src/components/layout/Header";
import { smokeRender } from "../test-utils";

test("renders Header and links the brand to /locate", () => {
    smokeRender(React.createElement(Header, { isDarkMode: false }));
    expect(screen.getByText("Key Management System")).toBeInTheDocument();
    const link = screen.getByTestId("header-home-link");
    expect(link).toHaveAttribute("href", "/locate");
});

test("renders the compact KMS title next to the full product name, left to CSS to pick by screen width", () => {
    smokeRender(React.createElement(Header, { isDarkMode: false }));
    const short = screen.getByTestId("header-title-short");
    const full = screen.getByTestId("header-title-full");
    expect(short).toHaveTextContent("KMS");
    expect(full).toHaveTextContent("Key Management System");
    // One heading only, so assistive technologies read a single title.
    expect(screen.getAllByRole("heading", { level: 1, hidden: true })).toHaveLength(1);
    expect(short.className.split(/\s+/)).toContain("wide:hidden");
    expect(full.className.split(/\s+/)).toEqual(expect.arrayContaining(["hidden", "wide:inline"]));
});
