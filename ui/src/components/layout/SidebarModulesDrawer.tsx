import { AppstoreOutlined, ReloadOutlined } from "@ant-design/icons";
import { Button, Drawer, Switch } from "antd";
import React, { useMemo, useRef } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router-dom";
import { useBranding } from "../../contexts/useBranding";
import { type MenuItem, getMenuItems, isCreateOrImportItem } from "../../menuItems";
import {
    DEFAULT_VISIBLE_MODULES,
    SIDEBAR_GROUP_I18N_KEYS,
    SIDEBAR_GROUP_ORDER,
    firstNavigableLeafKey,
    getAvailableOptionalModules,
} from "../../utils/sidebarModules";
import type { UiFeatures } from "../../utils/uiConfig";

interface SidebarModulesDrawerProps {
    open: boolean;
    onClose: () => void;
    isFips: boolean;
    features?: UiFeatures | null;
    hasCreateAccess: boolean;
    visibleModules: readonly string[];
    onToggleModule: (moduleKey: string) => void;
    onResetModules: () => void;
    returnFocusEl?: HTMLElement | null;
}

const SidebarModulesDrawer: React.FC<SidebarModulesDrawerProps> = ({
    open,
    onClose,
    isFips,
    features,
    hasCreateAccess,
    visibleModules,
    onToggleModule,
    onResetModules,
    returnFocusEl,
}) => {
    const { t } = useTranslation("layout");
    const { t: tMenu } = useTranslation("menu");
    const branding = useBranding();
    const navigate = useNavigate();
    const drawerBodyRef = useRef<HTMLDivElement>(null);

    const processedMenu = useMemo(() => {
        const raw = getMenuItems({
            enableCovercrypt: branding.enableCovercrypt,
            pqcLabel: branding.pqcLabel,
            isFips,
            features,
        });
        const applyAccess = (items: MenuItem[]): MenuItem[] =>
            items.map((item) => ({
                ...item,
                disabled: isCreateOrImportItem(item) ? !hasCreateAccess : item.disabled,
                ...(item.children ? { children: applyAccess(item.children) } : {}),
            }));
        return applyAccess(raw);
    }, [branding.enableCovercrypt, branding.pqcLabel, features, hasCreateAccess, isFips]);

    const availableModules = useMemo(() => getAvailableOptionalModules(processedMenu), [processedMenu]);
    const visibleSet = useMemo(() => new Set(visibleModules), [visibleModules]);

    const isDefaultSelection = useMemo(() => {
        const availableKeys = new Set(availableModules.map((m) => m.def.key));
        const defaultActive = DEFAULT_VISIBLE_MODULES.filter((k) => availableKeys.has(k));
        const currentActive = visibleModules.filter((k) => availableKeys.has(k));
        return defaultActive.length === currentActive.length && defaultActive.every((k) => currentActive.includes(k));
    }, [availableModules, visibleModules]);

    // Add window Escape listener while Drawer is open so Escape always closes it even after Reset defaults disables itself (V4).
    React.useEffect(() => {
        if (!open) return;
        const onKeyDown = (event: KeyboardEvent) => {
            if (event.key === "Escape" && !event.defaultPrevented) {
                event.preventDefault();
                event.stopPropagation();
                onClose();
            }
        };
        window.addEventListener("keydown", onKeyDown, true);
        return () => window.removeEventListener("keydown", onKeyDown, true);
    }, [onClose, open]);

    const displayLabel = (item: MenuItem): string => (item.rawLabel ? item.label : tMenu(item.key, { defaultValue: item.label }));

    return (
        <Drawer
            title={
                <span className="inline-flex items-center gap-2" data-testid="sidebar-modules-drawer-title">
                    <AppstoreOutlined aria-hidden="true" />
                    <span>{t("sidebarModules.title")}</span>
                </span>
            }
            open={open}
            onClose={onClose}
            afterOpenChange={(nextOpen) => {
                if (!nextOpen && returnFocusEl?.isConnected) {
                    returnFocusEl.focus();
                }
            }}
            width="min(420px, 100vw)"
            extra={
                <Button
                    size="small"
                    icon={<ReloadOutlined />}
                    disabled={isDefaultSelection}
                    onClick={() => {
                        onResetModules();
                        requestAnimationFrame(() => {
                            const content = drawerBodyRef.current?.closest(".ant-drawer-content");
                            const fallback =
                                drawerBodyRef.current?.querySelector<HTMLElement>('button[role="switch"]:not([disabled])') ??
                                content?.querySelector<HTMLElement>(".ant-drawer-close");
                            fallback?.focus();
                        });
                    }}
                    data-testid="reset-sidebar-modules-btn"
                >
                    {t("sidebarModules.resetDefaults")}
                </Button>
            }
        >
            <div ref={drawerBodyRef} className="flex flex-col gap-4" data-testid="sidebar-modules-drawer">
                <p className="m-0 text-xs text-slate-600 dark:text-slate-300">{t("sidebarModules.subtitle")}</p>

                {SIDEBAR_GROUP_ORDER.map((groupId) => {
                    const groupEntries = availableModules.filter((entry) => entry.def.group === groupId);
                    if (groupEntries.length === 0) return null;
                    const groupTitle = tMenu(SIDEBAR_GROUP_I18N_KEYS[groupId]);

                    return (
                        <section key={groupId} className="flex flex-col gap-2" data-testid={`sidebar-modules-group-${groupId}`}>
                            <h3 className="m-0 text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                                {groupTitle}
                            </h3>
                            <div className="flex flex-col gap-2">
                                {groupEntries.map(({ def, item }) => {
                                    const label = displayLabel(item);
                                    const checked = visibleSet.has(def.key);
                                    const targetRoute = `/${firstNavigableLeafKey(item)}`;
                                    return (
                                        <div
                                            key={def.key}
                                            className="flex items-center justify-between gap-3 rounded-md border border-slate-200 px-3 py-2 dark:border-slate-700"
                                            data-testid={`sidebar-module-row-${def.key}`}
                                        >
                                            <button
                                                type="button"
                                                onClick={() => {
                                                    onClose();
                                                    void navigate(targetRoute);
                                                }}
                                                data-testid={`open-module-${def.key}`}
                                                className="min-w-0 flex-1 cursor-pointer border-0 bg-transparent p-0 text-left text-inherit hover:underline"
                                            >
                                                <span className="flex items-center gap-2 text-sm font-medium">
                                                    {item.icon}
                                                    <span className="truncate">{label}</span>
                                                </span>
                                                <span className="mt-0.5 block text-xs text-slate-500 dark:text-slate-400">
                                                    {t(def.descriptionKey)}
                                                </span>
                                            </button>
                                            <Switch
                                                size="small"
                                                checked={checked}
                                                aria-label={`${label} (${groupTitle})`}
                                                onChange={() => onToggleModule(def.key)}
                                                data-testid={`toggle-module-${def.key}`}
                                            />
                                        </div>
                                    );
                                })}
                            </div>
                        </section>
                    );
                })}
            </div>
        </Drawer>
    );
};

export default SidebarModulesDrawer;
