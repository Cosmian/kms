import { fireEvent, screen, waitFor } from "@testing-library/react";
import React, { useState } from "react";
import { describe, expect, it, vi } from "vitest";
import UiTour, { type TourStepId } from "../../../src/components/layout/UiTour";
import { smokeRender } from "../test-utils";

const TourHarness: React.FC<{ hasHsm: boolean; hasUserMenu?: boolean; onClose?: () => void }> = ({
    hasHsm,
    hasUserMenu = true,
    onClose,
}) => {
    const [open, setOpen] = useState(true);
    const [stepId, setStepId] = useState<TourStepId>("welcome");
    return (
        <>
            <button data-testid="quick-jump-trigger" type="button">
                Search
            </button>
            <div data-testid="header-utilities">
                <button data-testid="help-menu-trigger" type="button">
                    Help
                </button>
            </div>
            {hasUserMenu && (
                <button data-testid="user-menu-trigger" type="button">
                    User
                </button>
            )}
            {hasHsm ? <a data-testid="footer-hsm">HSM</a> : <span data-testid="footer-hsm-preview">HSM example</span>}
            <UiTour
                open={open}
                stepId={stepId}
                hasHsm={hasHsm}
                hasUserMenu={hasUserMenu}
                onStepChange={setStepId}
                onClose={() => {
                    setOpen(false);
                    onClose?.();
                }}
            />
        </>
    );
};

describe("UiTour", () => {
    it("opens on the centered welcome card and lets the user close it immediately", async () => {
        const onClose = vi.fn();
        smokeRender(<TourHarness hasHsm={false} onClose={onClose} />);

        expect(await screen.findByTestId("tour-step-welcome")).toHaveTextContent("What's new in the interface");
        expect(screen.queryByTestId("tour-prev-btn")).not.toBeInTheDocument();

        fireEvent.click(screen.getByTestId("tour-decline-btn"));
        expect(onClose).toHaveBeenCalledTimes(1);
        await waitFor(() => expect(screen.queryByTestId("tour-step-welcome")).not.toBeInTheDocument());
    });

    it("walks through all 4 targeted passes with Next, Previous and Finish, adapting HSM copy", async () => {
        const onClose = vi.fn();
        smokeRender(<TourHarness hasHsm={false} onClose={onClose} />);

        expect(await screen.findByTestId("tour-step-welcome")).toBeInTheDocument();
        fireEvent.click(screen.getByTestId("tour-next-btn"));
        expect(await screen.findByTestId("tour-step-quick-jump")).toBeInTheDocument();

        fireEvent.click(screen.getByTestId("tour-next-btn"));
        expect(await screen.findByTestId("tour-step-utilities")).toBeInTheDocument();

        fireEvent.click(screen.getByTestId("tour-next-btn"));
        expect(await screen.findByTestId("tour-step-user-menu")).toBeInTheDocument();

        fireEvent.click(screen.getByTestId("tour-next-btn"));
        expect(await screen.findByTestId("tour-step-hsm")).toBeInTheDocument();
        expect(screen.getByText(/No HSM is configured on this deployment/i)).toBeInTheDocument();

        // Previous returns to User menu, then Next returns to HSM and Finish closes the tour.
        fireEvent.click(screen.getByTestId("tour-prev-btn"));
        expect(await screen.findByTestId("tour-step-user-menu")).toBeInTheDocument();

        fireEvent.click(screen.getByTestId("tour-next-btn"));
        fireEvent.click(await screen.findByTestId("tour-finish-btn"));
        expect(onClose).toHaveBeenCalledTimes(1);
    });

    it("omits the user menu step when no user menu is rendered and shows live HSM copy when HSMs exist", async () => {
        smokeRender(<TourHarness hasHsm={true} hasUserMenu={false} />);

        fireEvent.click(await screen.findByTestId("tour-next-btn")); // quick-jump
        fireEvent.click(await screen.findByTestId("tour-next-btn")); // utilities
        fireEvent.click(await screen.findByTestId("tour-next-btn")); // directly hsm

        expect(await screen.findByTestId("tour-step-hsm")).toBeInTheDocument();
        expect(screen.queryByTestId("tour-step-user-menu")).not.toBeInTheDocument();
        expect(screen.getByText(/Hover to inspect slots/i)).toBeInTheDocument();
    });

    it("keeps Tab and Shift+Tab focus inside the tour panel", async () => {
        smokeRender(<TourHarness hasHsm={false} />);
        const next = await screen.findByTestId("tour-next-btn");
        await waitFor(() => expect(next).toHaveFocus());

        // Tab from the last control wraps to the first one in the panel, never to the page behind.
        fireEvent.keyDown(next, { key: "Tab" });
        const first = document.activeElement as HTMLElement;
        expect(first).not.toBe(next);
        expect(first.closest(".ant-tour")).not.toBeNull();

        fireEvent.keyDown(first, { key: "Tab", shiftKey: true });
        expect(next).toHaveFocus();

        // Focus that escaped to the page is pulled back into the panel.
        screen.getByTestId("quick-jump-trigger").focus();
        fireEvent.keyDown(screen.getByTestId("quick-jump-trigger"), { key: "Tab" });
        expect(document.activeElement?.closest(".ant-tour")).not.toBeNull();
    });

    it("closes on Escape, blocks Ctrl+K while open, and keeps the HSM step stable if hasUserMenu arrives late", async () => {
        const onClose = vi.fn();
        const ctrlKListener = vi.fn();
        window.addEventListener("keydown", ctrlKListener);

        const LateIdentityHarness: React.FC = () => {
            const [hasUserMenu, setHasUserMenu] = useState(false);
            return (
                <>
                    <button data-testid="toggle-user" type="button" onClick={() => setHasUserMenu(true)}>
                        Enable user
                    </button>
                    <TourHarness hasHsm={false} hasUserMenu={hasUserMenu} onClose={onClose} />
                </>
            );
        };

        smokeRender(<LateIdentityHarness />);
        expect(await screen.findByTestId("tour-step-welcome")).toBeInTheDocument();

        // Ctrl+K is intercepted while the tour is open so Quick jump does not open behind it.
        fireEvent.keyDown(window, { key: "k", code: "KeyK", ctrlKey: true });
        expect(ctrlKListener).not.toHaveBeenCalled();

        // Reach the HSM step before user identity resolves, then flip hasUserMenu to true.
        fireEvent.click(screen.getByTestId("tour-next-btn")); // quick-jump
        fireEvent.click(screen.getByTestId("tour-next-btn")); // utilities
        fireEvent.click(screen.getByTestId("tour-next-btn")); // hsm
        expect(await screen.findByTestId("tour-step-hsm")).toBeInTheDocument();

        fireEvent.click(screen.getByTestId("toggle-user"));
        expect(screen.getByTestId("tour-step-hsm")).toBeInTheDocument();
        expect(screen.getByTestId("tour-finish-btn")).toBeInTheDocument();

        fireEvent.keyDown(window, { key: "Escape" });
        window.removeEventListener("keydown", ctrlKListener);

        expect(onClose).toHaveBeenCalledTimes(1);
        await waitFor(() => expect(document.activeElement).toBe(screen.getByTestId("help-menu-trigger")));
    });

    it("includes the grouped sidebar step right after welcome when hasSidebar is true", async () => {
        const WithSidebar: React.FC = () => {
            const [open, setOpen] = useState(true);
            const [stepId, setStepId] = useState<TourStepId>("welcome");
            return (
                <>
                    <aside data-testid="main-sidebar">Sidebar</aside>
                    <button data-testid="quick-jump-trigger" type="button">
                        Search
                    </button>
                    <div data-testid="header-utilities">
                        <button data-testid="help-menu-trigger" type="button">
                            Help
                        </button>
                    </div>
                    <span data-testid="footer-hsm-preview">HSM example</span>
                    <UiTour
                        open={open}
                        stepId={stepId}
                        hasSidebar={true}
                        hasHsm={false}
                        hasUserMenu={false}
                        onStepChange={setStepId}
                        onClose={() => setOpen(false)}
                    />
                </>
            );
        };

        smokeRender(<WithSidebar />);
        expect(await screen.findByTestId("tour-step-welcome")).toBeInTheDocument();
        fireEvent.click(screen.getByTestId("tour-next-btn"));
        expect(await screen.findByTestId("tour-step-sidebar")).toHaveTextContent("Grouped sidebar");
        fireEvent.click(screen.getByTestId("tour-next-btn"));
        expect(await screen.findByTestId("tour-step-quick-jump")).toBeInTheDocument();
    });

    it("uses legacy tour descriptions when legacyUi is true", async () => {
        const LegacyTourHarness: React.FC = () => {
            const [open, setOpen] = useState(true);
            const [stepId, setStepId] = useState<TourStepId>("welcome");
            return (
                <>
                    <button data-testid="quick-jump-trigger" type="button">
                        Search
                    </button>
                    <div data-testid="header-utilities">
                        <button data-testid="help-menu-trigger" type="button">
                            Help
                        </button>
                    </div>
                    <span data-testid="footer-hsm-preview">HSM example</span>
                    <UiTour
                        open={open}
                        stepId={stepId}
                        hasSidebar={false}
                        legacyUi={true}
                        hasHsm={false}
                        hasUserMenu={false}
                        onStepChange={setStepId}
                        onClose={() => setOpen(false)}
                    />
                </>
            );
        };

        smokeRender(<LegacyTourHarness />);
        expect(await screen.findByTestId("tour-step-welcome")).toBeInTheDocument();
        expect(screen.getByText(/currently viewing the classic CLI menu/i)).toBeInTheDocument();
        expect(screen.queryByText(/5 task groups/i)).not.toBeInTheDocument();

        fireEvent.click(screen.getByTestId("tour-next-btn")); // quick-jump
        fireEvent.click(screen.getByTestId("tour-next-btn")); // utilities
        expect(await screen.findByTestId("tour-step-utilities")).toBeInTheDocument();
        expect(screen.getByText(/switch to the new UI in Preferences/i)).toBeInTheDocument();
        expect(screen.queryByText(/customize sidebar modules/i)).not.toBeInTheDocument();
    });
});
