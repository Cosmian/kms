import { Button, Tour, type TourProps } from "antd";
import React, { useEffect, useMemo, useRef } from "react";
import { useTranslation } from "react-i18next";
import { isApplePlatform } from "../../utils/quickJump";

export interface UiTourProps {
    open: boolean;
    current: number;
    hasHsm: boolean;
    hasUserMenu: boolean;
    onChange: (step: number) => void;
    onClose: () => void;
}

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
const UiTour: React.FC<UiTourProps> = ({ open, current, hasHsm, hasUserMenu, onChange, onClose }) => {
    const { t } = useTranslation("layout");
    const apple = useMemo(isApplePlatform, []);
    const shortcut = apple ? "⌘K" : "Ctrl+K";
    const wasOpenRef = useRef(false);

    // rc-tour does not bind Escape: close the tour on Escape and restore focus to the Help trigger.
    useEffect(() => {
        if (!open) return;
        const onKeyDown = (event: KeyboardEvent) => {
            if (event.key !== "Escape") return;
            event.preventDefault();
            onClose();
        };
        window.addEventListener("keydown", onKeyDown);
        return () => window.removeEventListener("keydown", onKeyDown);
    }, [open, onClose]);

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
    }, [open, current]);

    const steps = useMemo<NonNullable<TourProps["steps"]>>(() => {
        const list: NonNullable<TourProps["steps"]> = [
            {
                title: <span data-testid="tour-step-welcome">{t("tour.welcomeTitle")}</span>,
                description: t("tour.welcomeDescription"),
                target: null,
                placement: "center",
            },
            {
                title: <span data-testid="tour-step-quick-jump">{t("tour.quickJumpTitle", { shortcut })}</span>,
                description: t("tour.quickJumpDescription"),
                target: () => document.querySelector<HTMLElement>('[data-testid="quick-jump-trigger"]') as HTMLElement,
                placement: "bottom",
            },
            {
                title: <span data-testid="tour-step-utilities">{t("tour.utilitiesTitle")}</span>,
                description: t("tour.utilitiesDescription"),
                target: () =>
                    findVisibleTarget('[data-testid="header-utilities"]', '[data-testid="header-overflow-trigger"]') as HTMLElement,
                placement: "bottomRight",
            },
        ];

        if (hasUserMenu) {
            list.push({
                title: <span data-testid="tour-step-user-menu">{t("tour.userMenuTitle")}</span>,
                description: t("tour.userMenuDescription"),
                target: () => document.querySelector<HTMLElement>('[data-testid="user-menu-trigger"]') as HTMLElement,
                placement: "bottomRight",
            });
        }

        list.push({
            title: <span data-testid="tour-step-hsm">{t("tour.hsmTitle")}</span>,
            description: hasHsm ? t("tour.hsmDescription") : t("tour.hsmDescriptionEmpty"),
            target: () =>
                document.querySelector<HTMLElement>(
                    hasHsm ? '[data-testid="footer-hsm"]' : '[data-testid="footer-hsm-preview"]',
                ) as HTMLElement,
            placement: "top",
        });

        return list;
    }, [hasHsm, hasUserMenu, shortcut, t]);

    const safeCurrent = Math.min(Math.max(0, current), steps.length - 1);

    return (
        <Tour
            open={open}
            current={safeCurrent}
            onChange={onChange}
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
                            <Button size="small" onClick={() => onChange(stepIndex - 1)} data-testid="tour-prev-btn">
                                {t("tour.previous")}
                            </Button>
                        )}
                        <Button
                            size="small"
                            type="primary"
                            onClick={() => (isLast ? onClose() : onChange(stepIndex + 1))}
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
