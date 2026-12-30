import { fireEvent, screen, waitFor } from "@testing-library/react";
import i18n from "i18next";
import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import HeaderActions, { type HeaderActionsProps } from "../../../src/components/layout/HeaderActions";
import * as utils from "../../../src/utils/utils";
import { smokeRender } from "../test-utils";

const baseProps = (overrides: Partial<HeaderActionsProps> = {}): HeaderActionsProps => ({
    isDarkMode: false,
    setIsDarkMode: vi.fn(),
    downloadTarget: "https://package.cosmian.com/kms",
    authMethod: "None",
    userId: null,
    currentUser: "admin",
    hasCreateAccess: true,
    onLogout: vi.fn(),
    onStartTour: vi.fn(),
    ...overrides,
});

describe("HeaderActions", () => {
    afterEach(() => {
        vi.restoreAllMocks();
    });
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

    it("opens Help menu with Documentation, API Documentation and Guided tour (without Quick jump)", async () => {
        const onStartTour = vi.fn();
        smokeRender(<HeaderActions {...baseProps({ onStartTour })} />);

        fireEvent.click(screen.getByTestId("help-menu-trigger"));
        await waitFor(() => expect(screen.getByTestId("help-docs-link")).toBeInTheDocument());
        expect(screen.getByTestId("help-api-docs-link")).toHaveAttribute("href", "/swagger");
        expect(screen.queryByTestId("help-quick-jump")).not.toBeInTheDocument();

        fireEvent.click(screen.getByTestId("help-guided-tour"));
        expect(onStartTour).toHaveBeenCalledTimes(1);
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

    it("shows only the workload of a SPIFFE ID on the button and the full ID in the menu", async () => {
        const spiffeId = "spiffe://prod.example.org/ns/key-management/sa/kms-operator";
        smokeRender(<HeaderActions {...baseProps({ authMethod: "SPIFFE", userId: spiffeId })} />);

        expect(screen.getByTestId("session-user-tag")).toHaveTextContent(/^kms-operator$/);
        expect(screen.getByTestId("user-menu-trigger")).toHaveAccessibleName(`User menu: ${spiffeId}`);
        fireEvent.click(screen.getByTestId("user-menu-trigger"));
        await waitFor(() => expect(screen.getByTestId("user-menu-identity")).toHaveTextContent(spiffeId));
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

    it("renders user initials in the avatar and shows create permission and Crypto Officer status lazily on open", async () => {
        const getSpy = vi.spyOn(utils, "getNoTTLVRequest").mockResolvedValue({
            enabled: true,
            users: ["jean-baptiste.delacroix@eviden.com"],
            active_co_users: ["jean-baptiste.delacroix@eviden.com"],
            custodians_count: 1,
            require_ceremony: true,
            ceremony_activated: true,
            is_crypto_officer: true,
        });

        smokeRender(
            <HeaderActions
                {...baseProps({
                    authMethod: "JWT",
                    userId: "jean-baptiste.delacroix@eviden.com",
                    serverUrl: "http://127.0.0.1:9998",
                    hasCreateAccess: false,
                })}
            />,
        );

        // Initials rendered in the avatar; no CO request fired until the menu opens.
        expect(screen.getByTestId("user-menu-trigger")).toHaveTextContent("JD");
        expect(getSpy).not.toHaveBeenCalled();

        fireEvent.click(screen.getByTestId("user-menu-trigger"));

        await waitFor(() => expect(screen.getByTestId("user-menu-co-status")).toHaveTextContent("Crypto Officer (active)"));
        expect(getSpy).toHaveBeenCalledWith("/access/crypto_officer/status", "http://127.0.0.1:9998");
        expect(screen.getByTestId("user-menu-create-perm")).toHaveTextContent("Cannot create objects");
        expect(screen.getByTestId("user-menu-privileged-perm")).toHaveTextContent("Privileged user");
        // Lists are not allowed inside role="menu" (axe aria-required-children).
        expect(screen.getByRole("menu").querySelector("ul:not([role]), li:not([role])")).toBeNull();
    });

    it("keeps the last Crypto Officer rows on reopen while the status refreshes, so Logout does not jump", async () => {
        const getSpy = vi
            .spyOn(utils, "getNoTTLVRequest")
            .mockResolvedValueOnce({
                enabled: true,
                users: ["alice"],
                active_co_users: [],
                custodians_count: 1,
                require_ceremony: false,
                ceremony_activated: false,
                is_crypto_officer: true,
            })
            .mockReturnValueOnce(new Promise(() => {}));

        smokeRender(<HeaderActions {...baseProps({ authMethod: "JWT", userId: "alice", serverUrl: "http://127.0.0.1:9998" })} />);
        const trigger = screen.getByTestId("user-menu-trigger");
        fireEvent.click(trigger);
        await waitFor(() => expect(screen.getByTestId("user-menu-co-status")).toHaveTextContent("Crypto Officer"));

        fireEvent.click(trigger);
        await waitFor(() => expect(trigger).toHaveAttribute("aria-expanded", "false"));
        fireEvent.click(trigger);
        await waitFor(() => expect(getSpy).toHaveBeenCalledTimes(2));
        expect(screen.getByTestId("user-menu-co-status")).toHaveTextContent("Crypto Officer");
        expect(screen.getByTestId("user-menu-privileged-perm")).toBeInTheDocument();
    });

    it("refreshes create access on every open and hides the Crypto Officer rows when the status request fails", async () => {
        const getSpy = vi.spyOn(utils, "getNoTTLVRequest").mockRejectedValue(new Error("401: Unauthorized"));
        const onRefreshAccess = vi.fn();
        smokeRender(
            <HeaderActions
                {...baseProps({
                    authMethod: "JWT",
                    userId: "alice",
                    serverUrl: "http://127.0.0.1:9998",
                    hasCreateAccess: false,
                    onRefreshAccess,
                })}
            />,
        );
        const trigger = screen.getByTestId("user-menu-trigger");

        fireEvent.click(trigger);
        await waitFor(() => expect(getSpy).toHaveBeenCalledTimes(1));
        expect(onRefreshAccess).toHaveBeenCalledTimes(1);
        expect(screen.getByTestId("user-menu-create-perm")).toHaveTextContent("Cannot create objects");
        expect(screen.queryByTestId("user-menu-co-status")).not.toBeInTheDocument();
        expect(screen.queryByTestId("user-menu-privileged-perm")).not.toBeInTheDocument();

        fireEvent.click(trigger);
        await waitFor(() => expect(trigger).toHaveAttribute("aria-expanded", "false"));
        expect(onRefreshAccess).toHaveBeenCalledTimes(1);
        fireEvent.click(trigger);
        await waitFor(() => expect(onRefreshAccess).toHaveBeenCalledTimes(2));
    });

    it("omits Crypto Officer and Privileged rows when CO is disabled on the server, and shows non-CO state when enabled", async () => {
        const getSpy = vi.spyOn(utils, "getNoTTLVRequest").mockResolvedValueOnce({
            enabled: false,
            users: [],
            active_co_users: [],
            custodians_count: 0,
            require_ceremony: false,
            ceremony_activated: false,
            is_crypto_officer: false,
        });

        const { unmount } = smokeRender(<HeaderActions {...baseProps({ serverUrl: "http://127.0.0.1:9998", hasCreateAccess: true })} />);
        fireEvent.click(screen.getByTestId("user-menu-trigger"));
        await waitFor(() => expect(getSpy).toHaveBeenCalledTimes(1));
        expect(screen.getByTestId("user-menu-create-perm")).toHaveTextContent("Can create objects");
        expect(screen.queryByTestId("user-menu-co-status")).not.toBeInTheDocument();
        expect(screen.queryByTestId("user-menu-privileged-perm")).not.toBeInTheDocument();
        unmount();

        getSpy.mockResolvedValueOnce({
            enabled: true,
            users: [],
            active_co_users: [],
            custodians_count: 2,
            require_ceremony: true,
            ceremony_activated: false,
            is_crypto_officer: false,
        });
        smokeRender(<HeaderActions {...baseProps({ serverUrl: "http://127.0.0.1:9998" })} />);
        fireEvent.click(screen.getByTestId("user-menu-trigger"));
        await waitFor(() => expect(screen.getByTestId("user-menu-co-status")).toHaveTextContent("Not a Crypto Officer"));
        expect(screen.queryByTestId("user-menu-privileged-perm")).not.toBeInTheDocument();
    });
});
