import { ScissorOutlined } from "@ant-design/icons";
import React from "react";
import type { MenuItem } from "../menuItems";

export type SidebarGroupId = "objects" | "crypto" | "integrations" | "governance" | "operations";

export const SIDEBAR_GROUP_ORDER: readonly SidebarGroupId[] = ["objects", "crypto", "integrations", "governance", "operations"];

export const SIDEBAR_GROUP_I18N_KEYS: Record<SidebarGroupId, string> = {
    objects: "group-objects",
    crypto: "group-crypto",
    integrations: "group-integrations",
    governance: "group-governance",
    operations: "group-operations",
};

export interface OptionalModuleDef {
    key: string;
    group: SidebarGroupId;
    descriptionKey: string;
}

/**
 * Optional sidebar modules placed into their natural semantic category (never a "Pinned" section).
 * Availability remains strictly governed by server `/ui/config` features, FIPS mode, and branding.
 */
const OPTIONAL_SIDEBAR_MODULES: readonly OptionalModuleDef[] = [
    { key: "sd", group: "objects", descriptionKey: "sidebarModules.desc.sd" },
    { key: "opaque-object", group: "objects", descriptionKey: "sidebarModules.desc.opaqueObject" },
    { key: "attributes", group: "objects", descriptionKey: "sidebarModules.desc.attributes" },
    { key: "cc", group: "crypto", descriptionKey: "sidebarModules.desc.cc" },
    { key: "mac", group: "crypto", descriptionKey: "sidebarModules.desc.mac" },
    { key: "derive-key", group: "crypto", descriptionKey: "sidebarModules.desc.deriveKey" },
    { key: "tokenize", group: "crypto", descriptionKey: "sidebarModules.desc.tokenize" },
    { key: "hyperscalers", group: "integrations", descriptionKey: "sidebarModules.desc.hyperscalers" },
    { key: "ssh", group: "integrations", descriptionKey: "sidebarModules.desc.ssh" },
    { key: "split-keys", group: "governance", descriptionKey: "sidebarModules.desc.splitKeys" },
    { key: "generate-password", group: "operations", descriptionKey: "sidebarModules.desc.generatePassword" },
];

/**
 * Default visible optional modules:
 * - Hyperscalers & Covercrypt (when non-FIPS & branding-enabled) per OOUX default profile.
 * - Secret Data & Opaque Object kept visible until Create / Import absorbs them.
 */
export const DEFAULT_VISIBLE_MODULES: readonly string[] = ["hyperscalers", "cc", "sd", "opaque-object"];

const VISIBLE_MODULES_STORAGE_KEY = "sidebarVisibleModules";

const VALID_OPTIONAL_KEYS = new Set(OPTIONAL_SIDEBAR_MODULES.map((m) => m.key));

export function loadVisibleSidebarModules(): string[] {
    try {
        const raw = window.localStorage.getItem(VISIBLE_MODULES_STORAGE_KEY);
        if (!raw) return [...DEFAULT_VISIBLE_MODULES];
        const parsed: unknown = JSON.parse(raw);
        if (!Array.isArray(parsed)) return [...DEFAULT_VISIBLE_MODULES];
        return parsed.filter((item): item is string => typeof item === "string" && VALID_OPTIONAL_KEYS.has(item));
    } catch {
        return [...DEFAULT_VISIBLE_MODULES];
    }
}

export function saveVisibleSidebarModules(keys: readonly string[]): void {
    try {
        const sanitized = keys.filter((k) => VALID_OPTIONAL_KEYS.has(k));
        window.localStorage.setItem(VISIBLE_MODULES_STORAGE_KEY, JSON.stringify(sanitized));
    } catch {
        /* ignore storage quota or privacy restrictions */
    }
}

export function firstNavigableLeafKey(item: MenuItem): string {
    if (!item.children || item.children.length === 0) return item.key;
    const enabledChild = item.children.find((child) => !child.disabled) ?? item.children[0];
    return firstNavigableLeafKey(enabledChild);
}

/** Builds the synthetic Split Keys governance module from `sym/keys/split` and `sym/keys/join`. */
function buildSplitKeysMenuItem(): MenuItem {
    return {
        key: "split-keys",
        label: "Split Keys",
        icon: React.createElement(ScissorOutlined),
        children: [
            { key: "sym/keys/split", label: "Split" },
            { key: "sym/keys/join", label: "Join" },
        ],
    };
}

export interface SemanticSidebarGroup {
    id: SidebarGroupId;
    i18nKey: string;
    items: MenuItem[];
}

/**
 * Resolves the catalog of optional modules actually available on this server/build
 * (filtering out non-FIPS modules in FIPS mode, disabled Covercrypt branding, or disabled `/ui/config` features).
 */
export function getAvailableOptionalModules(processedMenuItems: readonly MenuItem[]): Array<{ def: OptionalModuleDef; item: MenuItem }> {
    const byKey = new Map(processedMenuItems.map((item) => [item.key, item]));
    if (byKey.has("sym")) {
        byKey.set("split-keys", buildSplitKeysMenuItem());
    }
    return OPTIONAL_SIDEBAR_MODULES.flatMap((def) => {
        const item = byKey.get(def.key);
        return item ? [{ def, item }] : [];
    });
}

/**
 * Organizes `processedMenuItems` into the 5 OOUX semantic sidebar groups, omitting any empty group.
 */
export function buildSemanticSidebarGroups(
    processedMenuItems: readonly MenuItem[],
    visibleModules: readonly string[],
    hasCreateAccess: boolean,
): SemanticSidebarGroup[] {
    const byKey = new Map(processedMenuItems.map((item) => [item.key, item]));
    if (byKey.has("sym")) {
        byKey.set("split-keys", buildSplitKeysMenuItem());
    }

    const visibleSet = new Set(visibleModules);
    const pick = (key: string): MenuItem[] => {
        const found = byKey.get(key);
        return found ? [found] : [];
    };

    const pickOptional = (group: SidebarGroupId): MenuItem[] =>
        OPTIONAL_SIDEBAR_MODULES.filter((m) => m.group === group && visibleSet.has(m.key)).flatMap((m) => pick(m.key));

    const rawCert = byKey.get("certificates");
    const compactCertificates: MenuItem[] = rawCert
        ? [
              {
                  key: "certificates",
                  label: rawCert.label,
                  icon: rawCert.icon,
                  children: [
                      { key: "certificates/certs/certify", label: "Certify" },
                      { key: "certificates/certs/recertify", label: "ReCertify" },
                      { key: "certificates/certs/generate-csr", label: "Generate CSR" },
                      { key: "certificates/certs/validate", label: "Validate" },
                      { key: "certificates/certs/expiry", label: "Expiry" },
                      { key: "certificates/certs/generate-crl", label: "Download CRL" },
                      { key: "certificates/certs/timestamp", label: "Timestamp" },
                      { key: "certificates/certs/cms", label: "CMS" },
                      { key: "certificates/certs/import", label: "Import", disabled: !hasCreateAccess },
                      { key: "certificates/certs/export", label: "Export" },
                  ],
              },
          ]
        : [];

    const groups: SemanticSidebarGroup[] = [
        {
            id: "objects",
            i18nKey: SIDEBAR_GROUP_I18N_KEYS.objects,
            items: [...pick("locate"), ...pick("create-import"), ...compactCertificates, ...pick("kv-secrets"), ...pickOptional("objects")],
        },
        {
            id: "crypto",
            i18nKey: SIDEBAR_GROUP_I18N_KEYS.crypto,
            items: [...pick("crypto-studio"), ...pickOptional("crypto")],
        },
        {
            id: "integrations",
            i18nKey: SIDEBAR_GROUP_I18N_KEYS.integrations,
            items: [...pickOptional("integrations")],
        },
        {
            id: "governance",
            i18nKey: SIDEBAR_GROUP_I18N_KEYS.governance,
            items: [...pick("access-rights"), ...pick("inventory"), ...pickOptional("governance")],
        },
        {
            id: "operations",
            i18nKey: SIDEBAR_GROUP_I18N_KEYS.operations,
            items: [
                ...pick("server-health"),
                ...pick("events"),
                ...pick("hsm-status"),
                ...pick("support-bundle"),
                ...pickOptional("operations"),
            ],
        },
    ];

    return groups.filter((group) => group.items.length > 0);
}
