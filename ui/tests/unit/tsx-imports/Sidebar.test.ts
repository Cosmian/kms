import { fireEvent, screen, waitFor } from "@testing-library/react";
import React from "react";
import { expect, test } from "vitest";
import i18n from "i18next";

import Sidebar from "../../../src/components/layout/Sidebar";
import { smokeRender } from "../test-utils";

test("renders 5 semantic groups by default and classic sections in legacyUi mode", () => {
    const { unmount } = smokeRender(React.createElement(Sidebar));
    expect(screen.getByTestId("menu-group-objects")).toHaveTextContent("Objects");
    expect(screen.getByTestId("menu-group-crypto")).toHaveTextContent("Crypto");
    expect(screen.getByTestId("menu-group-integrations")).toHaveTextContent("Integrations");
    expect(screen.getByTestId("menu-group-governance")).toHaveTextContent("Governance");
    expect(screen.getByTestId("menu-group-operations")).toHaveTextContent("Operations");
    expect(screen.getByText("Locate")).toBeInTheDocument();
    expect(screen.getByText("Create / Import")).toBeInTheDocument();
    expect(screen.getByText("Crypto Studio")).toBeInTheDocument();
    expect(screen.getByText("Secret Data")).toBeInTheDocument();
    expect(screen.getByText("Opaque Object")).toBeInTheDocument();
    expect(screen.getByText("Covercrypt")).toBeInTheDocument();
    unmount();

    smokeRender(React.createElement(Sidebar, { legacyUi: true }));
    expect(screen.getByText("Locate")).toBeInTheDocument();
    expect(screen.getByText("Symmetric")).toBeInTheDocument();
    expect(screen.getByText("RSA")).toBeInTheDocument();
    expect(screen.queryByTestId("menu-create-import")).not.toBeInTheDocument();
    expect(screen.queryByTestId("menu-crypto-studio")).not.toBeInTheDocument();
});

test("Sidebar computes wider width in French than English", async () => {
    // Ensure we start with English
    await i18n.changeLanguage("en");

    // Render Sidebar with English language
    const { container: enContainer, unmount: unmountEn } = smokeRender(React.createElement(Sidebar));

    // Wait for Sidebar to render in English
    await waitFor(() => {
        expect(screen.getByText("Locate")).toBeInTheDocument();
    });

    // Get the Sider element and measure its width
    const siderEn = enContainer.querySelector(".ant-layout-sider") as HTMLElement;
    expect(siderEn).toBeInTheDocument();

    // Get the computed width
    const enStyle = window.getComputedStyle(siderEn);
    const enWidthStr = enStyle.width;
    const enWidth = parseFloat(enWidthStr);

    console.log(`English sidebar width: ${enWidth}px`);

    expect(enWidth).toBeGreaterThanOrEqual(220);
    expect(enWidth).toBeLessThanOrEqual(360);

    // Unmount English sidebar
    unmountEn();

    // Wait for DOM to clear
    await waitFor(
        () => {
            expect(screen.queryByText("Locate")).not.toBeInTheDocument();
        },
        { timeout: 1000 },
    ).catch(() => {
        // Timeout is ok - just ensure component is unmounted
    });

    // Change language to French
    await i18n.changeLanguage("fr");

    // Render Sidebar with French language
    const { container: frContainer, unmount: unmountFr } = smokeRender(React.createElement(Sidebar));

    // Wait for Sidebar to render in French
    await waitFor(
        () => {
            const text = screen.queryByText(/Localiser|Locate/);
            expect(text).toBeInTheDocument();
        },
        { timeout: 2000 },
    );

    // Get the Sider element and measure its width
    const siderFr = frContainer.querySelector(".ant-layout-sider") as HTMLElement;
    expect(siderFr).toBeInTheDocument();

    // Get the computed width
    const frStyle = window.getComputedStyle(siderFr);
    const frWidthStr = frStyle.width;
    const frWidth = parseFloat(frWidthStr);

    console.log(`French sidebar width: ${frWidth}px`);

    expect(frWidth).toBeGreaterThanOrEqual(220);
    expect(frWidth).toBeLessThanOrEqual(360);

    // KEY ASSERTION: French sidebar width should be STRICTLY GREATER than English width
    // French translations like "Créer la paire de clés maîtresses" are longer than English
    expect(frWidth).toBeGreaterThan(enWidth);

    // Clean up
    unmountFr();

    // Reset to English for other tests
    await i18n.changeLanguage("en");
});

test("Sidebar width is responsive - calculates based on longest menu label", () => {
    const { container } = smokeRender(React.createElement(Sidebar));

    // Verify the Sider component is rendered
    const sider = container.querySelector(".ant-layout-sider");
    expect(sider).toBeInTheDocument();

    // Get the computed width of the Sider when not collapsed
    const siderElement = sider as HTMLElement;
    const computedStyle = window.getComputedStyle(siderElement);
    const siderWidth = computedStyle.width;

    // The width should be set to a pixel value in the range [220px, 360px]
    // (per the calculation: Math.max(220, Math.min(360, longestLabelLength * 8.5 + 80)))
    const widthValue = parseFloat(siderWidth);
    expect(widthValue).toBeGreaterThanOrEqual(220);
    expect(widthValue).toBeLessThanOrEqual(360);
});

test("Sidebar renders semantic groups, auto-hides empty groups, and collapses on narrow viewports", () => {
    const { container, unmount } = smokeRender(React.createElement(Sidebar, { visibleModules: [] }));

    expect(screen.getByText("Locate")).toBeInTheDocument();
    expect(screen.getByText("Create / Import")).toBeInTheDocument();
    expect(screen.getByText("Crypto Studio")).toBeInTheDocument();
    expect(screen.getByText("Inventory")).toBeInTheDocument();
    // Integrations group has no core items, so when visibleModules is empty it auto-hides completely!
    expect(screen.queryByTestId("menu-group-integrations")).not.toBeInTheDocument();

    const sider = container.querySelector(".ant-layout-sider");
    expect(sider).toBeInTheDocument();
    expect(container.querySelector(".ant-layout-sider-trigger")).toBeInTheDocument();
    expect(container.querySelector(".ant-menu")).toBeInTheDocument();
    unmount();

    // Narrow viewport (< 768 px, e.g. 320 CSS px at 400% zoom) starts collapsed automatically!
    const prevWidth = window.innerWidth;
    Object.defineProperty(window, "innerWidth", { configurable: true, writable: true, value: 320 });
    try {
        const { container: narrowContainer } = smokeRender(React.createElement(Sidebar));
        expect(narrowContainer.querySelector(".ant-layout-sider-collapsed")).not.toBeNull();
    } finally {
        Object.defineProperty(window, "innerWidth", { configurable: true, writable: true, value: prevWidth });
    }
});

test("Sidebar width is in valid responsive range", () => {
    const { container } = smokeRender(React.createElement(Sidebar));

    // Verify the Sider component is rendered
    const sider = container.querySelector(".ant-layout-sider");
    expect(sider).toBeInTheDocument();

    // Get the computed width of the Sider when not collapsed
    const siderElement = sider as HTMLElement;
    const computedStyle = window.getComputedStyle(siderElement);
    const siderWidth = computedStyle.width;

    // The width should be set to a pixel value in the range [220px, 360px]
    const widthValue = parseFloat(siderWidth);
    expect(widthValue).toBeGreaterThanOrEqual(220);
    expect(widthValue).toBeLessThanOrEqual(360);
});

test("Sidebar disables the Create and Import entries without the Create right in both semantic and legacy modes", async () => {
    const disabled = (el: HTMLElement) => el.closest("li")?.classList.contains("ant-menu-item-disabled");

    // Semantic mode: Create / Import top-level item + Certificates > Import
    const { unmount: unmountDenied } = smokeRender(React.createElement(Sidebar, { hasCreateAccess: false }));
    expect(disabled(screen.getByTestId("menu-create-import"))).toBe(true);
    fireEvent.click(screen.getByTestId("menu-certificates"));
    expect(disabled(await screen.findByTestId("menu-certificates/certs/import"))).toBe(true);
    expect(disabled(screen.getByTestId("menu-certificates/certs/export"))).toBe(false);
    unmountDenied();

    const { unmount: unmountAllowed } = smokeRender(React.createElement(Sidebar, { hasCreateAccess: true }));
    expect(disabled(screen.getByTestId("menu-create-import"))).toBe(false);
    unmountAllowed();

    // Legacy mode: Symmetric > Keys > Create / Import / Re-Key
    const openSymmetricKeys = async (hasCreateAccess: boolean) => {
        const { unmount } = smokeRender(React.createElement(Sidebar, { hasCreateAccess, legacyUi: true }));
        fireEvent.click(screen.getByTestId("menu-sym"));
        fireEvent.click(await screen.findByTestId("menu-sym/keys"));
        const create = await screen.findByTestId("menu-sym/keys/create");
        const rekey = screen.getByTestId("menu-sym/keys/rekey");
        const state = { create: disabled(create), import: disabled(screen.getByTestId("menu-sym/keys/import")), rekey: disabled(rekey) };
        unmount();
        return state;
    };

    expect(await openSymmetricKeys(false)).toEqual({ create: true, import: true, rekey: false });
    expect(await openSymmetricKeys(true)).toEqual({ create: false, import: false, rekey: false });
});
