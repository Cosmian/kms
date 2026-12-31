import { Alert, Layout, Spin } from "antd";
import React, { useCallback, useEffect, useRef, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import { Link, Outlet, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../../contexts/useAuth";
import { useBranding } from "../../contexts/useBranding";
import { useCreateAccess } from "../../hooks/useCreateAccess";
import { getMenuItems } from "../../menuItems";
import {
    getLegacyMenuItems,
    loadLegacyUiMode,
    resolveLegacyUiTarget,
    resolveModernUiTarget,
    saveLegacyUiMode,
} from "../../utils/legacyUiBridge";
import { DEFAULT_VISIBLE_MODULES, loadVisibleSidebarModules, saveVisibleSidebarModules } from "../../utils/sidebarModules";
import Footer, { type HsmInstanceStatus } from "./Footer";
import Header from "./Header";
import HeaderActions from "./HeaderActions";
import QuickJump from "./QuickJump";
import Sidebar, { type SidebarOpenRequest } from "./Sidebar";
import SidebarModulesDrawer from "./SidebarModulesDrawer";
import UiTour, { type TourStepId } from "./UiTour";
import type { LayoutOutletContext } from "./NonFipsRoute";
import { fetchUiConfig, type UiFeatures } from "../../utils/uiConfig";
import { AuthMethod, getNoTTLVRequest } from "../../utils/utils";
import { SESSION_AUTH_METHODS } from "../../utils/userMenu";
import { fetchHealth, healthMarker } from "../../utils/health";

interface ServerInfo {
    version: string;
    fips_mode: boolean;
    hsm_instances: HsmInstanceStatus[];
    default_username: string;
}

type MainLayoutProps = {
    isDarkMode: boolean;
    setIsDarkMode: (value: boolean) => void;
    authMethod: AuthMethod;
    wasmError: boolean;
    /** Defined only when CERT is active and other methods are also configured. */
    onCertLogout?: () => void;
};

const MainLayout: React.FC<MainLayoutProps> = ({ isDarkMode, setIsDarkMode, authMethod, wasmError, onCertLogout }) => {
    const [serverVersion, setServerVersion] = useState("");
    const [serverHealth, setServerHealth] = useState<string>("");
    const [serverHealthLatencyMs, setServerHealthLatencyMs] = useState<number | null>(null);
    const [serverInfo, setServerInfo] = useState<ServerInfo | null>(null);
    const [loading, setLoading] = useState<boolean>(true);
    const { logout, serverUrl, userId } = useAuth();
    const { t } = useTranslation("layout");
    const [downloadTarget, setDownloadTarget] = useState<string>();
    const [currentUser, setCurrentUser] = useState<string | null>(null);
    const [tourOpen, setTourOpen] = useState(false);
    const [tourStepId, setTourStepId] = useState<TourStepId>("welcome");
    const [accessRefreshKey, setAccessRefreshKey] = useState(0);
    const [legacyUi, setLegacyUi] = useState<boolean>(() => loadLegacyUiMode());
    const [legacyOpenRequest, setLegacyOpenRequest] = useState<SidebarOpenRequest | null>(null);
    const [compactOverlayOpen, setCompactOverlayOpen] = useState(false);
    const [compactCollapseSeq, setCompactCollapseSeq] = useState(0);
    const closeCompactSidebar = useCallback(() => setCompactCollapseSeq((n) => n + 1), []);
    const [visibleModules, setVisibleModules] = useState<string[]>(() => loadVisibleSidebarModules());
    const [sidebarModulesOpen, setSidebarModulesOpen] = useState(false);
    const [modulesReturnFocusEl, setModulesReturnFocusEl] = useState<HTMLElement | null>(null);
    const navigate = useNavigate();
    const location = useLocation();
    const branding = useBranding();
    const hasCreateAccess = useCreateAccess(serverUrl, authMethod, accessRefreshKey);
    const [uiConfig, setUiConfig] = useState<{ serverUrl: string; userId: typeof userId; features?: UiFeatures }>();
    const features = uiConfig && uiConfig.serverUrl === serverUrl && uiConfig.userId === userId ? uiConfig.features : null;

    useEffect(() => {
        if (!serverUrl || (authMethod === "JWT" && !userId)) return;
        let cancelled = false;
        void fetchUiConfig(serverUrl).then((features) => {
            if (!cancelled) setUiConfig({ serverUrl, userId, features });
        });
        return () => {
            cancelled = true;
        };
    }, [authMethod, serverUrl, userId]);

    // Fail closed: until the server reports it is NOT in FIPS mode (or if /server-info is
    // unavailable), hide and block the features that do not exist in a FIPS build.
    const isFips = serverInfo?.fips_mode ?? true;

    const serverHealthLabel =
        serverHealthLatencyMs === null
            ? t("main.health", { status: serverHealth })
            : t("main.healthWithLatency", { status: serverHealth, latency: serverHealthLatencyMs });

    const fetchServerInfo = useCallback(async () => {
        if (authMethod != "JWT" || userId) {
            try {
                // Fetch /server-info first: it decides which features are available (FIPS mode),
                // so it must not depend on /version succeeding.
                const info = await getNoTTLVRequest("/server-info", serverUrl);
                setServerInfo(info as ServerInfo);
                const version = await getNoTTLVRequest("/version", serverUrl);
                setServerVersion(version);
                // Fetch the authenticated username via /me (runs through auth middleware).
                // This correctly returns the cert CN for CERT auth.
                try {
                    const me = await getNoTTLVRequest("/me", serverUrl);
                    if (me && typeof me === "object" && "user" in me) {
                        setCurrentUser((me as { user: string }).user);
                    }
                } catch {
                    // /me may fail if no auth is configured; fall back to default_username.
                    setCurrentUser((info as ServerInfo).default_username ?? null);
                }
            } catch {
                setServerVersion(t("main.unavailable"));
            } finally {
                setLoading(false);
            }
        } else {
            setLoading(false);
        }
    }, [authMethod, serverUrl, t, userId]);

    // /health is public and may be slow (the server bounds its HSM probes to 2 s): it has its own
    // request, so a DEGRADED, DOWN or unreachable node never hides the version or delays the page.
    const fetchServerHealth = useCallback(async () => {
        try {
            const health = await fetchHealth(serverUrl, 5_000);
            setServerHealth(health.status);
            setServerHealthLatencyMs(health.latency_ms);
        } catch {
            setServerHealth(t("main.unavailable"));
            setServerHealthLatencyMs(null);
        }
    }, [serverUrl, t]);

    const reportHealth = useCallback((status: string, latencyMs: number | null) => {
        setServerHealth(status);
        setServerHealthLatencyMs(latencyMs);
    }, []);

    const downloadCliUrl = "/download-cli";

    const determineDownloadTarget = useCallback(async () => {
        const kmsUrl = serverUrl + downloadCliUrl;
        try {
            const response = await fetch(kmsUrl, {
                method: "HEAD",
                credentials: "include",
            });

            if (response.status == 200) {
                setDownloadTarget(serverUrl + downloadCliUrl);
                return;
            }
        } catch {
            // Ignore network issues and fall back to the public package page.
        }

        setDownloadTarget("https://package.cosmian.com/kms");
    }, [downloadCliUrl, serverUrl]);

    useEffect(() => {
        fetchServerInfo();
        fetchServerHealth();
        determineDownloadTarget();
    }, [determineDownloadTarget, fetchServerHealth, fetchServerInfo]);

    const handleLogout = async () => {
        await logout();
    };

    const startTour = useCallback(() => {
        closeCompactSidebar();
        setTourStepId("welcome");
        setTourOpen(true);
    }, [closeCompactSidebar]);

    const closeTour = useCallback(() => {
        setTourOpen(false);
        setTourStepId("welcome");
    }, []);

    const refreshAccess = useCallback(() => {
        setAccessRefreshKey((n) => n + 1);
    }, []);

    const handleToggleModule = useCallback((moduleKey: string) => {
        setVisibleModules((prev) => {
            const next = prev.includes(moduleKey) ? prev.filter((k) => k !== moduleKey) : [...prev, moduleKey];
            saveVisibleSidebarModules(next);
            return next;
        });
    }, []);

    const handleResetModules = useCallback(() => {
        const defaults = [...DEFAULT_VISIBLE_MODULES];
        saveVisibleSidebarModules(defaults);
        setVisibleModules(defaults);
    }, []);

    const handleOpenSidebarModules = useCallback(
        (triggerEl: HTMLElement | null) => {
            closeCompactSidebar();
            setModulesReturnFocusEl(triggerEl);
            setSidebarModulesOpen(true);
        },
        [closeCompactSidebar],
    );

    const latestToggleCtxRef = useRef({
        legacyUi,
        pathname: location.pathname,
        search: location.search,
        isFips,
        features,
        enableCovercrypt: branding.enableCovercrypt,
        pqcLabel: branding.pqcLabel,
    });
    latestToggleCtxRef.current = {
        legacyUi,
        pathname: location.pathname,
        search: location.search,
        isFips,
        features,
        enableCovercrypt: branding.enableCovercrypt,
        pqcLabel: branding.pqcLabel,
    };

    const handleToggleLegacyUi = useCallback(() => {
        const ctx = latestToggleCtxRef.current;
        const nextLegacy = !ctx.legacyUi;
        saveLegacyUiMode(nextLegacy);
        setLegacyUi(nextLegacy);
        if (nextLegacy) {
            const legacyItems = getLegacyMenuItems(
                getMenuItems({
                    enableCovercrypt: ctx.enableCovercrypt,
                    pqcLabel: ctx.pqcLabel,
                    isFips: ctx.isFips,
                    features: ctx.features,
                }),
            );
            const target = resolveLegacyUiTarget(ctx.pathname, ctx.search, {
                isFips: ctx.isFips,
                legacyMenuItems: legacyItems,
            });
            const targetKey = target.path.replace(/^\/+/, "").split("?")[0] || "locate";
            setLegacyOpenRequest((prev) => ({
                id: (prev?.id ?? 0) + 1,
                keys: target.openKeys,
                targetKey,
            }));
            if (target.path !== `${ctx.pathname}${ctx.search}`) {
                void navigate(target.path);
            }
        } else {
            setLegacyOpenRequest(null);
            const modernPath = resolveModernUiTarget(ctx.pathname, ctx.search);
            if (modernPath !== `${ctx.pathname}${ctx.search}`) {
                void navigate(modernPath);
            }
        }
    }, [navigate]);

    const hasUserMenu = SESSION_AUTH_METHODS.has(authMethod) || Boolean(currentUser) || Boolean(onCertLogout);
    const hasHsm = (serverInfo?.hsm_instances?.length ?? 0) > 0;
    const showTourHsmPreview = tourOpen && !hasHsm && tourStepId === "hsm";

    return (
        <Layout>
            <Layout.Header className="fixed w-full z-10 h-16 px-2! sm:px-6! lg:px-[50px]! border-b flex items-center justify-between border-gray-300 dark:border-gray-700">
                <div className="flex items-center justify-between w-full h-full">
                    {/* Brand and actions share the free width equally from `lg` up, centering the search field;
                        below `lg` they take their natural widths so phone and tablet headers never clip. */}
                    <div className="flex min-w-0 items-center h-full lg:min-w-max lg:flex-1 lg:basis-0">
                        <Header isDarkMode={isDarkMode} />
                    </div>
                    <div className="mx-1.5 flex shrink-0 items-center sm:mx-2 lg:mx-3 lg:min-w-0 lg:shrink">
                        <QuickJump isFips={isFips} features={features} hasCreateAccess={hasCreateAccess} onOpen={closeCompactSidebar} />
                    </div>
                    <div className="flex shrink-0 items-center justify-end h-full lg:min-w-max lg:flex-1 lg:basis-0">
                        <HeaderActions
                            isDarkMode={isDarkMode}
                            setIsDarkMode={setIsDarkMode}
                            downloadTarget={downloadTarget}
                            authMethod={authMethod}
                            userId={userId}
                            currentUser={currentUser}
                            serverUrl={serverUrl}
                            hasCreateAccess={hasCreateAccess}
                            legacyUi={legacyUi}
                            onToggleLegacyUi={handleToggleLegacyUi}
                            onOpenSidebarModules={handleOpenSidebarModules}
                            onOverlayOpen={closeCompactSidebar}
                            onLogout={handleLogout}
                            onCertLogout={onCertLogout}
                            onStartTour={startTour}
                            onRefreshAccess={refreshAccess}
                        />
                    </div>
                </div>
            </Layout.Header>

            <Layout id="main-page" className="overflow-hidden" style={{ marginTop: 64, height: "calc(100vh - 64px)" }}>
                <Sidebar
                    isFips={isFips}
                    isDarkMode={isDarkMode}
                    features={features}
                    hasCreateAccess={hasCreateAccess}
                    legacyUi={legacyUi}
                    visibleModules={visibleModules}
                    externalOpenRequest={legacyOpenRequest}
                    externalCollapseSeq={compactCollapseSeq}
                    onCompactOverlayChange={setCompactOverlayOpen}
                />
                <Layout id="main-center" inert={compactOverlayOpen || undefined} className="flex min-w-0 flex-col overflow-hidden">
                    <Layout.Content id="main-content" className="min-w-0 flex-grow overflow-auto p-2 sm:p-4">
                        {import.meta.env.VITE_DEV_MODE === "true" && (
                            // antd resets the Alert margin, so the spacing lives on a wrapper.
                            <div className="mb-4" data-testid="dev-mode-banner">
                                <Alert
                                    message={
                                        <>
                                            {t("main.devUnrestricted")}
                                            {features === undefined && <span className="block">{t("main.devUiConfigUnavailable")}</span>}
                                        </>
                                    }
                                    type="info"
                                    showIcon
                                    closable
                                />
                            </div>
                        )}
                        {authMethod === "None" && (
                            <Alert
                                type="warning"
                                showIcon
                                banner
                                className="mb-4"
                                message={
                                    <span className="text-yellow-900 dark:text-yellow-200 font-bold">{t("main.authDisabledTitle")}</span>
                                }
                                description={
                                    <span className="text-yellow-900 dark:text-yellow-200">{t("main.authDisabledDescription")}</span>
                                }
                            />
                        )}
                        {wasmError && (
                            <Alert
                                type="warning"
                                showIcon
                                message={
                                    <span className="text-yellow-900 dark:text-yellow-200 font-bold">{t("main.wasmUnavailableTitle")}</span>
                                }
                                description={
                                    <span className="text-yellow-900 dark:text-yellow-200">
                                        <Trans i18nKey="main.wasmUnavailableDescription" ns="layout" components={{ code: <code /> }} />
                                    </span>
                                }
                            />
                        )}
                        {loading || features === null ? (
                            <Spin size="large" />
                        ) : (
                            <Outlet context={{ isFips, features, hasCreateAccess, reportHealth } satisfies LayoutOutletContext} />
                        )}
                    </Layout.Content>
                    <Footer
                        version={serverVersion}
                        health={
                            serverHealth ? (
                                <Link to="/server-health" data-testid="footer-health">
                                    {healthMarker(serverHealth)} {serverHealthLabel}
                                </Link>
                            ) : undefined
                        }
                        hsmInstances={serverInfo?.hsm_instances}
                        showTourHsmPreview={showTourHsmPreview}
                    />
                </Layout>
            </Layout>
            <SidebarModulesDrawer
                open={sidebarModulesOpen}
                onClose={() => setSidebarModulesOpen(false)}
                isFips={isFips}
                features={features}
                hasCreateAccess={hasCreateAccess}
                visibleModules={visibleModules}
                onToggleModule={handleToggleModule}
                onResetModules={handleResetModules}
                returnFocusEl={modulesReturnFocusEl}
            />
            <UiTour
                open={tourOpen}
                stepId={tourStepId}
                hasSidebar={!legacyUi}
                legacyUi={legacyUi}
                hasHsm={hasHsm}
                hasUserMenu={hasUserMenu}
                onStepChange={setTourStepId}
                onClose={closeTour}
            />
        </Layout>
    );
};

export default MainLayout;
