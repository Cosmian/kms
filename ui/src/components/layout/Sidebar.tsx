import { Layout, Menu, MenuProps } from "antd";
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useLocation, useNavigate } from "react-router-dom";
import { useBranding } from "../../contexts/useBranding";
import { MenuItem, getMenuItems, isCreateOrImportItem } from "../../menuItems.tsx";
import { getLegacyMenuItems } from "../../utils/legacyUiBridge";
import { DEFAULT_VISIBLE_MODULES, buildSemanticSidebarGroups } from "../../utils/sidebarModules";
import type { UiFeatures } from "../../utils/uiConfig";

const { Sider } = Layout;

interface LevelKeysProps {
    key?: string;
    children?: LevelKeysProps[];
}

interface SidebarProps {
    isFips?: boolean;
    isDarkMode?: boolean;
    features?: UiFeatures | null;
    hasCreateAccess?: boolean;
    legacyUi?: boolean;
    visibleModules?: readonly string[];
    externalOpenKeys?: readonly string[];
}

const NARROW_COLLAPSE_WIDTH = 768;
const COMPACT_SIDER_WIDTH = 640;

const Sidebar: React.FC<SidebarProps> = ({
    isFips = false,
    isDarkMode = false,
    features,
    hasCreateAccess = true,
    legacyUi = false,
    visibleModules = DEFAULT_VISIBLE_MODULES,
    externalOpenKeys,
}) => {
    const [viewportWidth, setViewportWidth] = useState<number>(() => (typeof window !== "undefined" ? window.innerWidth : 1024));
    const [collapsed, setCollapsed] = useState<boolean>(() => typeof window !== "undefined" && window.innerWidth < NARROW_COLLAPSE_WIDTH);
    const wasNarrowRef = useRef<boolean>(typeof window !== "undefined" && window.innerWidth < NARROW_COLLAPSE_WIDTH);
    const navigate = useNavigate();
    const location = useLocation();
    const [stateOpenKeys, setStateOpenKeys] = useState<string[]>([]);
    const branding = useBranding();
    const { t } = useTranslation("menu");

    useEffect(() => {
        const syncViewport = () => {
            const w = window.innerWidth;
            setViewportWidth(w);
            const nowNarrow = w < NARROW_COLLAPSE_WIDTH;
            if (nowNarrow !== wasNarrowRef.current) {
                wasNarrowRef.current = nowNarrow;
                setCollapsed(nowNarrow);
            }
        };
        window.addEventListener("resize", syncViewport);
        const ro = new ResizeObserver(syncViewport);
        ro.observe(document.documentElement);
        return () => {
            window.removeEventListener("resize", syncViewport);
            ro.disconnect();
        };
    }, []);

    const selectedKey = location.pathname.replace(/^\/+/, "") || "locate";

    useEffect(() => {
        if (!externalOpenKeys || externalOpenKeys.length === 0) return;
        setStateOpenKeys([...externalOpenKeys]);
        let cancelled = false;
        let attempts = 0;
        const tryScroll = () => {
            if (cancelled) return;
            const siderEl = document.querySelector<HTMLElement>('[data-testid="main-sidebar"]');
            const target = siderEl?.querySelector<HTMLElement>(`[data-testid="menu-${CSS.escape(selectedKey)}"]`);
            if (target && target.getBoundingClientRect().height > 0) {
                // Wait one more short beat if submenu expand transition is still growing
                if (attempts < 8) {
                    attempts += 1;
                    setTimeout(tryScroll, 45);
                    return;
                }
                target.scrollIntoView({ block: "center" });
                return;
            }
            if (++attempts < 15) {
                setTimeout(tryScroll, 45);
            }
        };
        const timer = setTimeout(tryScroll, 60);
        return () => {
            cancelled = true;
            clearTimeout(timer);
        };
    }, [externalOpenKeys, selectedKey]);

    const menuItems = useMemo(
        () => getMenuItems({ enableCovercrypt: branding.enableCovercrypt, pqcLabel: branding.pqcLabel, isFips, features }),
        [branding.enableCovercrypt, branding.pqcLabel, isFips, features],
    );

    // Process menu items to disable "Create" and "Import" options based on access rights
    const processedMenuItems = useMemo(() => {
        const processItems = (items: MenuItem[]): MenuItem[] => {
            return items.map((item) => {
                const newItem = { ...item };
                if (isCreateOrImportItem(item)) {
                    newItem.disabled = !hasCreateAccess;
                }
                if (newItem.children) {
                    newItem.children = processItems(newItem.children);
                }
                return newItem;
            });
        };

        return processItems(menuItems);
    }, [menuItems, hasCreateAccess]);

    const semanticGroups = useMemo(
        () => buildSemanticSidebarGroups(processedMenuItems, visibleModules, hasCreateAccess),
        [hasCreateAccess, processedMenuItems, visibleModules],
    );

    const activeTreeForSizingAndLevels = useMemo<MenuItem[]>(
        () => (legacyUi ? getLegacyMenuItems(processedMenuItems) : semanticGroups.flatMap((g) => g.items)),
        [legacyUi, processedMenuItems, semanticGroups],
    );

    const levelKeys = useMemo(() => {
        const key: Record<string, number> = {};
        const func = (items2: LevelKeysProps[], level = 1) => {
            items2.forEach((item) => {
                if (item.key) {
                    key[item.key] = level;
                }
                if (item.children) {
                    func(item.children, level + 1);
                }
            });
        };
        func(activeTreeForSizingAndLevels as LevelKeysProps[]);
        return key;
    }, [activeTreeForSizingAndLevels]);

    const onOpenChange: MenuProps["onOpenChange"] = (openKeys: string[]) => {
        const currentOpenKey = openKeys.find((key) => stateOpenKeys.indexOf(key) === -1);
        if (currentOpenKey !== undefined) {
            const repeatIndex = openKeys
                .filter((key: string) => key !== currentOpenKey)
                .findIndex((key: string) => levelKeys[key] === levelKeys[currentOpenKey]);

            setStateOpenKeys(
                openKeys
                    .filter((_, index: number) => index !== repeatIndex)
                    .filter((key: string) => (levelKeys[key] ?? 1) <= (levelKeys[currentOpenKey] ?? 1)),
            );
        } else {
            setStateOpenKeys(openKeys);
        }
    };

    // Menu labels are i18n keys: translate via the "menu" namespace, falling
    // back to the English/branding label. rawLabel items (e.g. the branding-
    // provided PQC label) are rendered verbatim.
    const displayLabel = useCallback((item: MenuItem) => (item.rawLabel ? item.label : t(item.key, { defaultValue: item.label })), [t]);

    // Calculate sidebar width based on longest label in the current language.
    const siderWidth = useMemo(() => {
        const allLabels: string[] = [];
        const traverse = (menuItem: MenuItem) => {
            allLabels.push(displayLabel(menuItem));
            menuItem.children?.forEach(traverse);
        };
        activeTreeForSizingAndLevels.forEach(traverse);
        const longestLabelLength = allLabels.reduce((max, label) => Math.max(max, label.length), 0);
        const computed = Math.max(220, Math.min(360, Math.ceil(longestLabelLength * 8.5 + 80)));
        if (viewportWidth < COMPACT_SIDER_WIDTH) {
            return Math.min(computed, Math.max(180, viewportWidth - 72));
        }
        return computed;
    }, [activeTreeForSizingAndLevels, displayLabel, viewportWidth]);

    // Strip custom MenuItem fields (rawLabel, feature, collapsedlabel) so React never warns on DOM props.
    const decorateMenuItems = useCallback(
        (items: MenuItem[]): NonNullable<MenuProps["items"]> =>
            items.map((item) => ({
                key: item.key,
                icon: item.icon,
                disabled: item.disabled,
                label: <span data-testid={`menu-${item.key}`}>{displayLabel(item)}</span>,
                ...(item.children ? { children: decorateMenuItems(item.children) } : {}),
            })),
        [displayLabel],
    );

    const modifiedMenuItems = useMemo<NonNullable<MenuProps["items"]>>(() => {
        if (legacyUi) {
            return decorateMenuItems(getLegacyMenuItems(processedMenuItems));
        }
        const result: NonNullable<MenuProps["items"]> = [];
        semanticGroups.forEach((group, idx) => {
            if (idx > 0) {
                result.push({ type: "divider", key: `div-${group.id}` });
            }
            const groupLabel = t(group.i18nKey);
            result.push({
                type: "group",
                key: `grp-${group.id}`,
                label: collapsed ? "" : <span data-testid={`menu-group-${group.id}`}>{groupLabel}</span>,
                children: decorateMenuItems(group.items),
            });
        });
        return result;
    }, [collapsed, decorateMenuItems, legacyUi, processedMenuItems, semanticGroups, t]);

    const isCompactViewport = viewportWidth < COMPACT_SIDER_WIDTH;
    const collapsedWidth = isCompactViewport ? 48 : 80;
    const isCompactOverlayOpen = isCompactViewport && !collapsed;

    return (
        <>
            {/* Keep the 48 px rail space reserved so opening the compact menu overlays the page instead of crushing it */}
            {isCompactOverlayOpen && (
                <>
                    <div className="h-full w-12 shrink-0" aria-hidden="true" />
                    <div
                        className="fixed inset-x-0 bottom-0 top-16 z-20 bg-black/30"
                        data-testid="sidebar-compact-backdrop"
                        onClick={() => setCollapsed(true)}
                        aria-hidden="true"
                    />
                </>
            )}
            <Sider
                collapsible
                collapsed={collapsed}
                onCollapse={(val) => {
                    setCollapsed(val);
                }}
                width={siderWidth}
                collapsedWidth={collapsedWidth}
                data-testid="main-sidebar"
                className={
                    isCompactOverlayOpen ? "fixed! bottom-0! left-0! top-16! z-30 h-[calc(100vh-64px)] shadow-xl" : "h-full shrink-0"
                }
                style={{
                    position: isCompactOverlayOpen ? "fixed" : "sticky",
                    top: isCompactOverlayOpen ? 64 : 0,
                    overflow: "auto",
                    background: "var(--cosmian-sidebar-bg)",
                }}
            >
                <Menu
                    mode="inline"
                    theme={isDarkMode ? "dark" : (branding.menuTheme ?? "light")}
                    selectedKeys={[selectedKey]}
                    openKeys={collapsed ? undefined : stateOpenKeys}
                    onOpenChange={onOpenChange}
                    items={modifiedMenuItems}
                    onClick={({ key }: { key: string }) => {
                        void navigate(key);
                        if (isCompactViewport) {
                            setCollapsed(true);
                        }
                    }}
                    className="h-full border-r-0"
                    style={{ fontWeight: "500", overflow: "auto", background: "var(--cosmian-sidebar-bg)" }}
                />
            </Sider>
        </>
    );
};

export default Sidebar;
