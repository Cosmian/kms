import {
    ApiOutlined,
    BookOutlined,
    CheckCircleOutlined,
    ClockCircleOutlined,
    DownloadOutlined,
    DownOutlined,
    LogoutOutlined,
    MinusCircleOutlined,
    MoonOutlined,
    MoreOutlined,
    QuestionCircleOutlined,
    SearchOutlined,
    SettingOutlined,
    SunOutlined,
    UserOutlined,
} from "@ant-design/icons";
import { Avatar, Button, Dropdown, Popover, Segmented, Tag, Tooltip, type MenuProps } from "antd";
import React, { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { SUPPORTED_LOCALES, type SupportedLocale } from "../../i18n";
import { LOCALE_REGISTRY } from "../../i18n/localeRegistry";
import { isApplePlatform } from "../../utils/quickJump";
import type { UiFeatures } from "../../utils/uiConfig";
import {
    isCryptoOfficerStatus,
    isPrivilegedUser,
    resolveCoRoleState,
    userInitials,
    type CryptoOfficerStatus,
} from "../../utils/userMenu";
import { AuthMethod, DOCS_BASE_URL, getNoTTLVRequest } from "../../utils/utils";
import LanguageSwitcher from "../common/LanguageSwitcher";

export interface HeaderActionsProps {
    isDarkMode: boolean;
    setIsDarkMode: (value: boolean) => void;
    downloadTarget?: string;
    authMethod: AuthMethod;
    userId: string | null;
    currentUser: string | null;
    serverUrl?: string;
    hasCreateAccess?: boolean;
    features?: UiFeatures | null;
    onLogout: () => Promise<void> | void;
    onCertLogout?: () => void;
    onOpenQuickJump: () => void;
}

const SESSION_AUTH_METHODS: ReadonlySet<AuthMethod> = new Set(["JWT", "AUTH_VERIFIER", "AUTH_VERIFIER_SAML", "SPIFFE"]);

const ICON_BTN_CLASS = "flex! h-9! w-9! items-center! justify-center! text-base! text-inherit!";

const HeaderActions: React.FC<HeaderActionsProps> = ({
    isDarkMode,
    setIsDarkMode,
    downloadTarget,
    authMethod,
    userId,
    currentUser,
    serverUrl,
    hasCreateAccess = true,
    features,
    onLogout,
    onCertLogout,
    onOpenQuickJump,
}) => {
    const { t, i18n } = useTranslation("layout");
    const [prefsOpen, setPrefsOpen] = useState(false);
    const [helpOpen, setHelpOpen] = useState(false);
    const [userMenuOpen, setUserMenuOpen] = useState(false);
    const [coState, setCoState] = useState<{ key: string; status: CryptoOfficerStatus | null } | null>(null);
    const prefsTriggerRef = useRef<HTMLButtonElement>(null);
    const prefsContentRef = useRef<HTMLDivElement>(null);
    const apple = useMemo(isApplePlatform, []);
    const shortcutHint = apple ? "⌘K" : "Ctrl+K";

    useEffect(() => {
        if (!prefsOpen) return;
        let attempts = 0;
        let rafId = 0;
        const focusFirstControl = () => {
            const container = prefsContentRef.current;
            const target =
                container?.querySelector<HTMLElement>("input:checked") ??
                container?.querySelector<HTMLElement>('input:not([disabled]), button:not([disabled]), [tabindex]:not([tabindex="-1"])');
            if (target) {
                target.focus();
                if (document.activeElement === target) return;
            }
            if (++attempts < 10) {
                rafId = requestAnimationFrame(focusFirstControl);
            }
        };
        rafId = requestAnimationFrame(focusFirstControl);
        return () => cancelAnimationFrame(rafId);
    }, [prefsOpen]);

    const closePreferences = () => {
        setPrefsOpen(false);
        prefsTriggerRef.current?.focus();
    };

    const isSessionAuth = SESSION_AUTH_METHODS.has(authMethod);
    const displayUser = isSessionAuth ? userId : currentUser;
    const canLogout = isSessionAuth || Boolean(onCertLogout);
    const handleLogout = isSessionAuth ? onLogout : onCertLogout;
    const initials = useMemo(() => userInitials(displayUser), [displayUser]);

    const coKey = `${serverUrl ?? ""}\0${displayUser ?? ""}`;
    const coStatus = coState && coState.key === coKey ? coState.status : undefined;

    // Fetch Crypto Officer status lazily when the user opens the menu so initial page load
    // makes no extra request and reopening reflects recent ceremony activations/revocations.
    useEffect(() => {
        if (!userMenuOpen || !serverUrl) return;
        let cancelled = false;
        void getNoTTLVRequest("/access/crypto_officer/status", serverUrl)
            .then((response) => {
                if (cancelled) return;
                setCoState({ key: coKey, status: isCryptoOfficerStatus(response) ? response : null });
            })
            .catch(() => {
                if (!cancelled) setCoState({ key: coKey, status: null });
            });
        return () => {
            cancelled = true;
        };
    }, [userMenuOpen, serverUrl, coKey]);

    const coRoleState = resolveCoRoleState(coStatus, features);
    const privileged = isPrivilegedUser(coStatus, features);

    const authMethodLabel = useMemo(() => {
        switch (authMethod) {
            case "JWT":
                return t("login.oidc");
            case "AUTH_VERIFIER":
                return t("login.authVerifier");
            case "AUTH_VERIFIER_SAML":
                return t("login.saml");
            case "SPIFFE":
                return t("login.spiffe");
            case "CERT":
                return t("login.certificate");
            default:
                return t("header.authNone");
        }
    }, [authMethod, t]);

    const preferencesContent = (
        <div
            ref={prefsContentRef}
            className="w-60 space-y-3"
            data-testid="preferences-popover"
            onKeyDown={(event) => {
                if (event.key === "Escape" && !event.defaultPrevented) {
                    event.stopPropagation();
                    closePreferences();
                }
            }}
        >
            <div>
                <div className="mb-1.5 text-xs font-medium text-slate-600 dark:text-slate-300">{t("header.theme")}</div>
                <Segmented
                    block
                    value={isDarkMode ? "dark" : "light"}
                    onChange={(value) => setIsDarkMode(value === "dark")}
                    options={[
                        { value: "light", label: t("header.themeLight"), icon: <SunOutlined /> },
                        { value: "dark", label: t("header.themeDark"), icon: <MoonOutlined /> },
                    ]}
                    aria-label={t("header.theme")}
                    data-testid="theme-segmented"
                />
            </div>
            <div>
                <div className="mb-1.5 text-xs font-medium text-slate-600 dark:text-slate-300">{t("header.language")}</div>
                <LanguageSwitcher />
            </div>
        </div>
    );

    const helpItems: NonNullable<MenuProps["items"]> = [
        {
            key: "documentation",
            icon: <BookOutlined />,
            label: (
                <a href={DOCS_BASE_URL} target="_blank" rel="noopener noreferrer" data-testid="help-docs-link">
                    {t("header.documentation")}
                </a>
            ),
        },
        {
            key: "api-docs",
            icon: <ApiOutlined />,
            label: (
                <a href="/swagger" target="_blank" rel="noopener noreferrer" data-testid="help-api-docs-link">
                    {t("footer.apiDocumentation")}
                </a>
            ),
        },
        { type: "divider" },
        {
            key: "quick-jump",
            icon: <SearchOutlined />,
            label: (
                <span className="flex items-center justify-between gap-4" data-testid="help-quick-jump">
                    <span>{t("quickJump.dialogTitle")}</span>
                    <kbd className="rounded border border-slate-300 px-1.5 py-0.5 font-mono text-[11px] text-slate-600 dark:border-slate-600 dark:text-slate-300">
                        {shortcutHint}
                    </kbd>
                </span>
            ),
            onClick: () => {
                setHelpOpen(false);
                onOpenQuickJump();
            },
        },
    ];

    const coStatusRow = useMemo(() => {
        switch (coRoleState) {
            case "active":
                return {
                    icon: <CheckCircleOutlined className="shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />,
                    text: t("header.coActive"),
                    muted: false,
                };
            case "active-ceremony":
                return {
                    icon: <CheckCircleOutlined className="shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />,
                    text: t("header.coCeremonyActive"),
                    muted: false,
                };
            case "ceremony-inactive":
                return {
                    icon: <ClockCircleOutlined className="shrink-0 text-amber-600 dark:text-amber-400" aria-hidden="true" />,
                    text: t("header.coCeremonyInactive"),
                    muted: false,
                };
            case "not-assigned":
                return {
                    icon: <MinusCircleOutlined className="shrink-0 text-slate-400 dark:text-slate-500" aria-hidden="true" />,
                    text: t("header.coNotAssigned"),
                    muted: true,
                };
            default:
                return null;
        }
    }, [coRoleState, t]);

    const userMenuItems: NonNullable<MenuProps["items"]> = [
        {
            key: "identity",
            type: "group",
            label: (
                <div className="max-w-[260px] py-0.5" data-testid="user-menu-identity">
                    {displayUser && <div className="break-all text-sm font-medium text-slate-900 dark:text-slate-100">{displayUser}</div>}
                    <Tag className="mt-1.5! mr-0!" data-testid="user-menu-auth-tag">
                        {authMethodLabel}
                    </Tag>
                    <ul
                        className="mt-2.5 mb-0 list-none space-y-1 border-t border-slate-200 pt-2 pl-0 text-xs text-slate-700 dark:border-slate-700 dark:text-slate-200"
                        data-testid="user-menu-attributes"
                    >
                        <li
                            className={`flex items-center gap-1.5 ${hasCreateAccess ? "" : "text-slate-500 dark:text-slate-400"}`}
                            data-testid="user-menu-create-perm"
                        >
                            {hasCreateAccess ? (
                                <CheckCircleOutlined className="shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                            ) : (
                                <MinusCircleOutlined className="shrink-0 text-slate-400 dark:text-slate-500" aria-hidden="true" />
                            )}
                            <span>{hasCreateAccess ? t("header.permCreateAllowed") : t("header.permCreateDenied")}</span>
                        </li>
                        {coStatusRow && (
                            <li
                                className={`flex items-center gap-1.5 ${coStatusRow.muted ? "text-slate-500 dark:text-slate-400" : ""}`}
                                data-testid="user-menu-co-status"
                            >
                                {coStatusRow.icon}
                                <span>{coStatusRow.text}</span>
                            </li>
                        )}
                        {privileged && (
                            <li className="flex items-center gap-1.5" data-testid="user-menu-privileged-perm">
                                <CheckCircleOutlined className="shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                                <span>{t("header.permPrivileged")}</span>
                            </li>
                        )}
                    </ul>
                </div>
            ),
            children: [],
        },
        ...(canLogout && handleLogout
            ? [
                  { type: "divider" as const },
                  {
                      key: "logout",
                      icon: <LogoutOutlined />,
                      label: <span data-testid="logout-btn">{t("main.logout")}</span>,
                      onClick: () => {
                          void handleLogout();
                      },
                  },
              ]
            : []),
    ];

    const currentLocale = SUPPORTED_LOCALES.includes(i18n.language as SupportedLocale) ? (i18n.language as SupportedLocale) : "en";

    const overflowItems: NonNullable<MenuProps["items"]> = [
        ...(downloadTarget
            ? [
                  {
                      key: "download-cli",
                      icon: <DownloadOutlined />,
                      label: (
                          <a href={downloadTarget} target="_blank" rel="noopener noreferrer">
                              {t("main.downloadCli")}
                          </a>
                      ),
                  },
              ]
            : []),
        {
            key: "toggle-theme",
            icon: isDarkMode ? <SunOutlined /> : <MoonOutlined />,
            label: <span data-testid="overflow-toggle-theme">{isDarkMode ? t("header.switchToLight") : t("header.switchToDark")}</span>,
            onClick: () => setIsDarkMode(!isDarkMode),
        },
        {
            key: "language",
            label: t("header.language"),
            children: SUPPORTED_LOCALES.map((locale) => ({
                key: `locale-${locale}`,
                label: (
                    <span data-testid={`overflow-locale-${locale}`}>
                        {LOCALE_REGISTRY[locale].label + (locale === currentLocale ? " ✓" : "")}
                    </span>
                ),
                onClick: () => {
                    void i18n.changeLanguage(locale);
                },
            })),
        },
        { type: "divider" },
        ...helpItems,
    ];

    return (
        <div className="flex items-center gap-1" data-testid="header-actions">
            {/* Desktop utilities (PatternFly Zone 3): Download CLI -> Settings -> Help */}
            <div className="hidden items-center gap-1 md:flex">
                {downloadTarget && (
                    <Tooltip title={t("main.downloadCli")}>
                        <Button
                            type="text"
                            href={downloadTarget}
                            target="_blank"
                            rel="noopener noreferrer"
                            icon={<DownloadOutlined />}
                            aria-label={t("main.downloadCli")}
                            data-testid="download-cli-btn"
                            className={ICON_BTN_CLASS}
                        />
                    </Tooltip>
                )}

                <Popover
                    content={preferencesContent}
                    trigger="click"
                    placement="bottomRight"
                    arrow={false}
                    open={prefsOpen}
                    onOpenChange={setPrefsOpen}
                >
                    <Tooltip title={prefsOpen ? undefined : t("header.preferences")}>
                        <Button
                            ref={prefsTriggerRef}
                            type="text"
                            icon={<SettingOutlined />}
                            aria-label={t("header.preferences")}
                            aria-expanded={prefsOpen}
                            data-testid="preferences-menu-trigger"
                            className={ICON_BTN_CLASS}
                            onKeyDown={(event) => {
                                if (event.key === "Escape" && prefsOpen) {
                                    event.stopPropagation();
                                    setPrefsOpen(false);
                                }
                            }}
                        />
                    </Tooltip>
                </Popover>

                <Dropdown
                    menu={{ items: helpItems }}
                    trigger={["click"]}
                    placement="bottomRight"
                    open={helpOpen}
                    onOpenChange={setHelpOpen}
                >
                    <Tooltip title={helpOpen ? undefined : t("header.help")}>
                        <Button
                            type="text"
                            icon={<QuestionCircleOutlined />}
                            aria-label={t("header.help")}
                            aria-expanded={helpOpen}
                            data-testid="help-menu-trigger"
                            className={ICON_BTN_CLASS}
                        />
                    </Tooltip>
                </Dropdown>
            </div>

            {/* Compact kebab overflow for narrow viewports (< md) */}
            <div className="flex items-center md:hidden">
                <Dropdown menu={{ items: overflowItems }} trigger={["click"]} placement="bottomRight">
                    <Button
                        type="text"
                        icon={<MoreOutlined />}
                        aria-label={t("header.moreActions")}
                        data-testid="header-overflow-trigger"
                        className={ICON_BTN_CLASS}
                    />
                </Dropdown>
            </div>

            {/* PatternFly Zone 4: User menu, always right-most */}
            {(displayUser || canLogout) && (
                <Dropdown
                    menu={{ items: userMenuItems }}
                    trigger={["click"]}
                    placement="bottomRight"
                    open={userMenuOpen}
                    onOpenChange={setUserMenuOpen}
                >
                    <Button
                        type="text"
                        aria-label={displayUser ? `${t("header.userMenu")}: ${displayUser}` : t("header.userMenu")}
                        aria-expanded={userMenuOpen}
                        data-testid="user-menu-trigger"
                        className="flex! h-9! items-center! gap-2! px-2! text-inherit!"
                    >
                        <Avatar
                            size="small"
                            icon={initials ? undefined : <UserOutlined />}
                            className="shrink-0! bg-slate-200! text-xs! font-semibold! text-slate-700! dark:bg-slate-700! dark:text-slate-100!"
                        >
                            {initials}
                        </Avatar>
                        {displayUser && (
                            <span
                                className="hidden max-w-[150px] truncate text-sm font-medium sm:inline"
                                data-testid={isSessionAuth ? "session-user-tag" : "current-user-tag"}
                            >
                                {displayUser}
                            </span>
                        )}
                        <DownOutlined className="shrink-0 text-[10px] opacity-65" aria-hidden="true" />
                    </Button>
                </Dropdown>
            )}
        </div>
    );
};

export default HeaderActions;
