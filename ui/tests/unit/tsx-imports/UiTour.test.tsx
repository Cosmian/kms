import { fireEvent, screen, waitFor } from "@testing-library/react";
import React, { useState } from "react";
import { describe, expect, it, vi } from "vitest";
import UiTour from "../../../src/components/layout/UiTour";
import { smokeRender } from "../test-utils";

const TourHarness: React.FC<{ hasHsm: boolean; hasUserMenu?: boolean; onClose?: () => void }> = ({
    hasHsm,
    hasUserMenu = true,
    onClose,
}) => {
    const [open, setOpen] = useState(true);
    const [step, setStep] = useState(0);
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
                current={step}
                hasHsm={hasHsm}
                hasUserMenu={hasUserMenu}
                onChange={setStep}
                onClose={() => {
                    setOpen(false);
                    onClose?.();
                }}
            />
        </>
    );
};

describe("UiTour", () => {
    it("opens on the centered welcome card and lets the user decline immediately with Not now", async () => {
        const onClose = vi.fn();
        smokeRender(<TourHarness hasHsm={false} onClose={onClose} />);

        expect(await screen.findByTestId("tour-step-welcome")).toHaveTextContent("The KMS interface is evolving");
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

    it("closes on Escape and restores focus to the Help trigger", async () => {
        const onClose = vi.fn();
        smokeRender(<TourHarness hasHsm={false} onClose={onClose} />);

        expect(await screen.findByTestId("tour-step-welcome")).toBeInTheDocument();
        fireEvent.keyDown(window, { key: "Escape" });

        expect(onClose).toHaveBeenCalledTimes(1);
        await waitFor(() => expect(document.activeElement).toBe(screen.getByTestId("help-menu-trigger")));
    });
});
