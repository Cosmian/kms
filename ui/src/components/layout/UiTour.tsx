import { Button, Tour, type TourProps } from "antd";
import React, { useEffect, useMemo, useRef } from "react";
import { useTranslation } from "react-i18next";
import { isApplePlatform, isQuickJumpHotkey } from "../../utils/quickJump";

export type TourStepId = "welcome" | "sidebar" | "quick-jump" | "utilities" | "user-menu" | "hsm";

interface UiTourProps {
    open: boolean;
    stepId: TourStepId;
    hasSidebar?: boolean;
    legacyUi?: boolean;
    hasHsm: boolean;
    hasUserMenu: boolean;
    onStepChange: (stepId: TourStepId) => void;
    onClose: () => void;
}

type TourStepEntry = NonNullable<TourProps["steps"]>[number] & { id: TourStepId };

const TABBABLE_SELECTOR = 'button:not([disabled]), [href], input:not([disabled]), [tabindex]:not([tabindex="-1"])';

function findVisibleTarget(...selectors: string[]): HTMLElement | null {
    let fallback: HTMLElement | null = null;
    for (const selector of selectors) {
        const el = document.querySelector<HTMLElement>(selector);
        if (!el) continue;
        fallback ??= el;
        if (el.getClientRects().length > 0) return el;
    }
    return fallback;
}

/**
 * Optional, user-launched guided tour introducing the updated masthead and footer HSM position.
 * Starts on a centered welcome card where the user can decline immediately or step through the UI.
 */
const UiTour: React.FC<UiTourProps> = ({
    open,
    stepId,
    hasSidebar = false,
    legacyUi = false,
    hasHsm,
    hasUserMenu,
    onStepChange,
    onClose,
}) => {
    const { t } = useTranslation("layout");
    const apple = useMemo(isApplePlatform, []);
    const shortcut = apple ? "⌘K" : "Ctrl+K";
    const wasOpenRef = useRef(false);

    // rc-tour does not bind Escape or trap Tab focus; also block Ctrl+K so Quick jump
    // cannot open behind the tour overlay.
    useEffect(() => {
        if (!open) return;
        const onKeyDown = (event: KeyboardEvent) => {
            if (event.key === "Escape") {
                event.preventDefault();
                event.stopImmediatePropagation();
                onClose();
                return;
            }
            if (isQuickJumpHotkey(event, apple)) {
                event.preventDefault();
                event.stopImmediatePropagation();
                return;
            }
            if (event.key === "Tab") {
                const panel = document.querySelector<HTMLElement>(".ant-tour:not(.ant-tour-hidden)");
                if (!panel) return;
                const tabbables = Array.from(panel.querySelectorAll<HTMLElement>(TABBABLE_SELECTOR));
                if (tabbables.length === 0) return;
                const first = tabbables[0];
                const last = tabbables[tabbables.length - 1];
                const active = document.activeElement as HTMLElement | null;
                if (event.shiftKey) {
                    if (!active || active === first || !panel.contains(active)) {
                        event.preventDefault();
                        last.focus();
                    }
                } else if (!active || active === last || !panel.contains(active)) {
                    event.preventDefault();
                    first.focus();
                }
            }
        };
        window.addEventListener("keydown", onKeyDown, true);
        return () => window.removeEventListener("keydown", onKeyDown, true);
    }, [open, apple, onClose]);

    useEffect(() => {
        if (open) {
            wasOpenRef.current = true;
            const rafId = requestAnimationFrame(() => {
                const nextBtn = document.querySelector<HTMLElement>('[data-testid="tour-next-btn"], [data-testid="tour-finish-btn"]');
                nextBtn?.focus();
            });
            return () => cancelAnimationFrame(rafId);
        }
        if (wasOpenRef.current) {
            wasOpenRef.current = false;
            findVisibleTarget('[data-testid="help-menu-trigger"]', '[data-testid="header-overflow-trigger"]')?.focus();
        }
    }, [open, stepId]);

    const steps = useMemo<TourStepEntry[]>(() => {
        const list: TourStepEntry[] = [
            {
                id: "welcome",
                title: <span data-testid="tour-step-welcome">{t("tour.welcomeTitle")}</span>,
                description: legacyUi ? t("tour.welcomeDescriptionLegacy") : t("tour.welcomeDescription"),
                target: null,
                placement: "center",
            },
        ];

        if (hasSidebar) {
            list.push({
                id: "sidebar",
                title: <span data-testid="tour-step-sidebar">{t("tour.sidebarTitle")}</span>,
                description: t("tour.sidebarDescription"),
                target: () => document.querySelector<HTMLElement>('[data-testid="main-sidebar"]') as HTMLElement,
                placement: "right",
            });
        }

        list.push(
            {
                id: "quick-jump",
                title: <span data-testid="tour-step-quick-jump">{t("tour.quickJumpTitle", { shortcut })}</span>,
                description: t("tour.quickJumpDescription"),
                target: () => document.querySelector<HTMLElement>('[data-testid="quick-jump-trigger"]') as HTMLElement,
                placement: "bottom",
            },
            {
                id: "utilities",
                title: <span data-testid="tour-step-utilities">{t("tour.utilitiesTitle")}</span>,
                description: legacyUi ? t("tour.utilitiesDescriptionLegacy") : t("tour.utilitiesDescription"),
                target: () =>
                    findVisibleTarget('[data-testid="header-utilities"]', '[data-testid="header-overflow-trigger"]') as HTMLElement,
                placement: "bottomRight",
            },
        );

        if (hasUserMenu) {
            list.push({
                id: "user-menu",
                title: <span data-testid="tour-step-user-menu">{t("tour.userMenuTitle")}</span>,
                description: t("tour.userMenuDescription"),
                target: () => document.querySelector<HTMLElement>('[data-testid="user-menu-trigger"]') as HTMLElement,
                placement: "bottomRight",
            });
        }

        list.push({
            id: "hsm",
            title: <span data-testid="tour-step-hsm">{t("tour.hsmTitle")}</span>,
            description: hasHsm ? t("tour.hsmDescription") : t("tour.hsmDescriptionEmpty"),
            target: () =>
                document.querySelector<HTMLElement>(
                    hasHsm ? '[data-testid="footer-hsm"]' : '[data-testid="footer-hsm-preview"]',
                ) as HTMLElement,
            placement: "top",
        });

        return list;
    }, [hasHsm, hasSidebar, hasUserMenu, legacyUi, shortcut, t]);

    const currentIndex = Math.max(
        0,
        steps.findIndex((step) => step.id === stepId),
    );
    const goToIndex = (index: number) => {
        const next = steps[Math.min(Math.max(0, index), steps.length - 1)];
        if (next) onStepChange(next.id);
    };

    return (
        <Tour
            open={open}
            current={currentIndex}
            onChange={goToIndex}
            onClose={onClose}
            onFinish={onClose}
            steps={steps}
            disabledInteraction
            actionsRender={(_originNode, { current: stepIndex, total }) => {
                const isFirst = stepIndex === 0;
                const isLast = stepIndex === total - 1;
                return (
                    <>
                        {isFirst ? (
                            <Button size="small" onClick={onClose} data-testid="tour-decline-btn">
                                {t("tour.notNow")}
                            </Button>
                        ) : (
                            <Button size="small" onClick={() => goToIndex(stepIndex - 1)} data-testid="tour-prev-btn">
                                {t("tour.previous")}
                            </Button>
                        )}
                        <Button
                            size="small"
                            type="primary"
                            onClick={() => (isLast ? onClose() : goToIndex(stepIndex + 1))}
                            data-testid={isLast ? "tour-finish-btn" : "tour-next-btn"}
                        >
                            {isLast ? t("tour.finish") : t("tour.next")}
                        </Button>
                    </>
                );
            }}
        />
    );
};

export default UiTour;
