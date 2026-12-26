import { fireEvent, screen, waitFor } from "@testing-library/react";
import i18n from "i18next";
import React from "react";
import { describe, expect, it, vi } from "vitest";
import HeaderActions, { type HeaderActionsProps } from "../../../src/components/layout/HeaderActions";
import { smokeRender } from "../test-utils";

const baseProps = (overrides: Partial<HeaderActionsProps> = {}): HeaderActionsProps => ({
    isDarkMode: false,
    setIsDarkMode: vi.fn(),
    downloadTarget: "https://package.cosmian.com/kms",
    authMethod: "None",
    userId: null,
    currentUser: "admin",
    onLogout: vi.fn(),
    onOpenQuickJump: vi.fn(),
    ...overrides,
});

describe("HeaderActions", () => {
    it("renders Download CLI icon button with external link attributes and omits it when downloadTarget is absent", () => {
        const { unmount } = smokeRender(<HeaderActions {...baseProps()} />);
        const download = screen.getByTestId("download-cli-btn");
        expect(download).toHaveAttribute("href", "https://package.cosmian.com/kms");
        expect(download).toHaveAttribute("target", "_blank");
        expect(download).toHaveAttribute("rel", "noopener noreferrer");
        unmount();

        smokeRender(<HeaderActions {...baseProps({ downloadTarget: undefined })} />);
        expect(screen.queryByTestId("download-cli-btn")).not.toBeInTheDocument();
    });

    it("opens Preferences popover and switches theme", async () => {
        const setIsDarkMode = vi.fn();
        smokeRender(<HeaderActions {...baseProps({ setIsDarkMode })} />);

        fireEvent.click(screen.getByTestId("preferences-menu-trigger"));
        await waitFor(() => expect(screen.getByTestId("preferences-popover")).toBeInTheDocument());
        expect(screen.getByTestId("language-switcher")).toBeInTheDocument();

        fireEvent.click(screen.getByText("Dark"));
        expect(setIsDarkMode).toHaveBeenCalledWith(true);

        // Escape inside Preferences closes the popover and returns focus to the gear trigger.
        const popover = screen.getByTestId("preferences-popover");
        fireEvent.keyDown(popover, { key: "Escape" });
        await waitFor(() => expect(screen.getByTestId("preferences-menu-trigger")).toHaveAttribute("aria-expanded", "false"));
        expect(document.activeElement).toBe(screen.getByTestId("preferences-menu-trigger"));
    });

    it("opens Help menu with Documentation, API Documentation and Quick jump trigger", async () => {
        const onOpenQuickJump = vi.fn();
        smokeRender(<HeaderActions {...baseProps({ onOpenQuickJump })} />);

        fireEvent.click(screen.getByTestId("help-menu-trigger"));
        await waitFor(() => expect(screen.getByTestId("help-docs-link")).toBeInTheDocument());
        expect(screen.getByTestId("help-api-docs-link")).toHaveAttribute("href", "/swagger");

        fireEvent.click(screen.getByTestId("help-quick-jump"));
        expect(onOpenQuickJump).toHaveBeenCalledTimes(1);
    });

    it("shows full identity and Logout in User menu for session auth and invokes onLogout", async () => {
        const onLogout = vi.fn();
        const email = "jean-baptiste.delacroix@eviden.com";
        smokeRender(<HeaderActions {...baseProps({ authMethod: "JWT", userId: email, onLogout })} />);

        expect(screen.getByTestId("session-user-tag")).toHaveTextContent(email);
        fireEvent.click(screen.getByTestId("user-menu-trigger"));

        await waitFor(() => expect(screen.getByTestId("logout-btn")).toBeInTheDocument());
        expect(screen.getByTestId("user-menu-identity")).toHaveTextContent(email);
        expect(screen.getByTestId("user-menu-auth-tag")).toHaveTextContent("OIDC");

        fireEvent.click(screen.getByTestId("logout-btn"));
        expect(onLogout).toHaveBeenCalledTimes(1);
    });

    it("omits Logout in User menu when authMethod is None without onCertLogout, and supports onCertLogout for CERT", async () => {
        const { unmount } = smokeRender(<HeaderActions {...baseProps({ authMethod: "None", currentUser: "admin" })} />);
        expect(screen.getByTestId("current-user-tag")).toHaveTextContent("admin");
        fireEvent.click(screen.getByTestId("user-menu-trigger"));
        await waitFor(() => expect(screen.getByTestId("user-menu-identity")).toBeInTheDocument());
        expect(screen.queryByTestId("logout-btn")).not.toBeInTheDocument();
        unmount();

        const onCertLogout = vi.fn();
        smokeRender(<HeaderActions {...baseProps({ authMethod: "CERT", currentUser: "cert-cn", onCertLogout })} />);
        fireEvent.click(screen.getByTestId("user-menu-trigger"));
        await waitFor(() => expect(screen.getByTestId("logout-btn")).toBeInTheDocument());
        fireEvent.click(screen.getByTestId("logout-btn"));
        expect(onCertLogout).toHaveBeenCalledTimes(1);
    });

    it("narrow overflow menu toggles the theme", async () => {
        const setIsDarkMode = vi.fn();
        smokeRender(<HeaderActions {...baseProps({ setIsDarkMode })} />);
        fireEvent.click(screen.getByTestId("header-overflow-trigger"));
        fireEvent.click(await screen.findByTestId("overflow-toggle-theme"));
        expect(setIsDarkMode).toHaveBeenCalledWith(true);
    });

    it("narrow overflow menu switches the language", async () => {
        smokeRender(<HeaderActions {...baseProps()} />);
        fireEvent.click(screen.getByTestId("header-overflow-trigger"));
        const title = await screen.findByText("Language");
        const submenuTitle = title.closest(".ant-dropdown-menu-submenu-title");
        if (!submenuTitle) throw new Error("language submenu title not rendered");
        fireEvent.mouseEnter(submenuTitle);
        fireEvent.click(title);
        fireEvent.click(await screen.findByTestId("overflow-locale-fr"));
        await waitFor(() => expect(i18n.language).toBe("fr"));
        await i18n.changeLanguage("en");
    });
});
