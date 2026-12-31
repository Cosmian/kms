import type { MenuItem } from "../menuItems";
import type { CryptoFamily, CryptoVerb } from "./keyCapabilities";

const LEGACY_UI_STORAGE_KEY = "legacyUi";

const UNIFIED_ONLY_MENU_KEYS = new Set(["create-import", "crypto-studio"]);

/**
 * Ephemeral in-memory hint of the key family currently inspected on `/crypto-studio`
 * (never persisted, never holds a key ID). Used only to pick the matching legacy submenu
 * when the user clicks "Go back to legacy UI" from Crypto Studio.
 */
let activeStudioFamilyHint: CryptoFamily | undefined;
let activeStudioMacModeHint: "compute" | "verify" | undefined;

export function setActiveStudioFamilyHint(family: CryptoFamily | undefined): void {
    activeStudioFamilyHint = family;
}

export function setActiveStudioMacModeHint(mode: "compute" | "verify" | undefined): void {
    activeStudioMacModeHint = mode;
}

export function verbSupportsFamily(verb: CryptoVerb, family: Exclude<CryptoFamily, "other">, isFips: boolean): boolean {
    if (isFips && (family === "pgp" || family === "fpe")) {
        return false;
    }
    switch (verb) {
        case "encrypt":
        case "decrypt":
            return true;
        case "sign":
        case "verify":
            return family === "rsa" || family === "ec" || family === "pqc" || (!isFips && family === "pgp");
        case "encapsulate":
        case "decapsulate":
            return family === "pqc";
        default:
            return false;
    }
}

export function loadLegacyUiMode(): boolean {
    try {
        return window.localStorage.getItem(LEGACY_UI_STORAGE_KEY) === "true";
    } catch {
        return false;
    }
}

export function saveLegacyUiMode(enabled: boolean): void {
    try {
        window.localStorage.setItem(LEGACY_UI_STORAGE_KEY, enabled ? "true" : "false");
    } catch {
        /* ignore storage restrictions */
    }
}

/** Filters out unified-only top-level pages so Legacy UI shows the classic per-family CLI tree. */
export function getLegacyMenuItems(items: readonly MenuItem[]): MenuItem[] {
    return items.filter((item) => !UNIFIED_ONLY_MENU_KEYS.has(item.key));
}

/** Finds the ancestor menu keys that contain `routeKey` so the legacy submenu opens automatically. */
export function findMenuAncestorKeys(items: readonly MenuItem[], routeKey: string): string[] {
    const normalized = routeKey.replace(/^\/+/, "");
    const walk = (nodes: readonly MenuItem[], trail: string[]): string[] | null => {
        for (const node of nodes) {
            if (node.key === normalized) return trail;
            if (node.children && node.children.length > 0) {
                const found = walk(node.children, [...trail, node.key]);
                if (found) return found;
            }
        }
        return null;
    };
    return walk(items, []) ?? [];
}

export interface LegacyUiNavigationTarget {
    path: string;
    openKeys: string[];
}

/**
 * Maps the current unified OOUX route to its closest classic per-family route and open submenu trail
 * when the user clicks "Go back to legacy UI".
 */
export function resolveLegacyUiTarget(
    pathname: string,
    search: string,
    options?: {
        isFips?: boolean;
        studioFamily?: CryptoFamily;
        macSubMode?: "compute" | "verify";
        legacyMenuItems?: readonly MenuItem[];
    },
): LegacyUiNavigationTarget {
    const isFips = options?.isFips ?? true;
    const cleanPath = pathname.replace(/^\/+/, "");
    const params = new URLSearchParams(search);

    if (cleanPath === "create-import") {
        const tab = params.get("tab") === "import" ? "import" : "create";
        const rawFamily = params.get("family") ?? "sym";
        if (tab === "import") {
            if (rawFamily === "certificate") {
                return { path: "/certificates/certs/import", openKeys: ["certificates", "certificates/certs"] };
            }
            const fam =
                rawFamily === "rsa" || rawFamily === "ec" || rawFamily === "pqc"
                    ? rawFamily
                    : !isFips && (rawFamily === "pgp" || rawFamily === "fpe")
                      ? rawFamily
                      : "sym";
            return { path: `/${fam}/keys/import`, openKeys: [fam, `${fam}/keys`] };
        }
        const createFam =
            rawFamily === "rsa" || rawFamily === "ec" || rawFamily === "pqc"
                ? rawFamily
                : !isFips && (rawFamily === "pgp" || rawFamily === "fpe")
                  ? rawFamily
                  : "sym";
        return { path: `/${createFam}/keys/create`, openKeys: [createFam, `${createFam}/keys`] };
    }

    if (cleanPath === "crypto-studio") {
        const verb = params.get("verb") ?? "encrypt";
        const urlFamily = params.get("family") as CryptoFamily | null;
        const urlMacMode = params.get("mode");
        // A loaded key always wins; while no key is loaded, the URL family hint preserves round-trip fidelity (W5).
        const family = options?.studioFamily ?? activeStudioFamilyHint ?? (urlFamily || undefined);

        if (verb === "hash") {
            return { path: "/sym/hash", openKeys: ["sym"] };
        }
        if (verb === "mac") {
            const macMode = options?.macSubMode ?? activeStudioMacModeHint ?? (urlMacMode === "verify" ? "verify" : "compute");
            return { path: `/mac/${macMode}`, openKeys: ["mac"] };
        }
        if (verb === "encapsulate" || verb === "decapsulate") {
            return { path: `/pqc/${verb}`, openKeys: ["pqc"] };
        }
        if (verb === "sign" || verb === "verify") {
            const signFam = family === "ec" || family === "pqc" ? family : !isFips && family === "pgp" ? "pgp" : "rsa";
            return { path: `/${signFam}/${verb}`, openKeys: [signFam] };
        }
        const encAction = verb === "decrypt" ? "decrypt" : "encrypt";
        const encFam =
            family === "rsa" || family === "ec" || family === "pqc" || family === "certificates"
                ? family
                : !isFips && (family === "pgp" || family === "fpe")
                  ? family
                  : "sym";
        return { path: `/${encFam}/${encAction}`, openKeys: [encFam] };
    }

    const openKeys = options?.legacyMenuItems ? findMenuAncestorKeys(options.legacyMenuItems, cleanPath) : [];
    const targetPath = pathname.startsWith("/") ? `${pathname}${search}` : `/${pathname}${search}`;
    return { path: targetPath || "/locate", openKeys };
}

/**
 * Maps a classic per-family route back to its unified OOUX page when the user clicks "Switch to new UI".
 */
export function resolveModernUiTarget(pathname: string, search = ""): string {
    const clean = pathname.replace(/^\/+/, "");

    const createMatch = /^(sym|rsa|ec|pqc|pgp|fpe)\/keys\/create$/.exec(clean);
    if (createMatch) {
        return `/create-import?tab=create&family=${createMatch[1]}`;
    }

    const importMatch = /^(sym|rsa|ec|pqc|pgp|fpe)\/keys\/import$/.exec(clean);
    if (importMatch) {
        const fam = importMatch[1] === "sym" ? "symmetric" : importMatch[1];
        return `/create-import?tab=import&family=${fam}`;
    }

    if (clean === "certificates/certs/import") {
        return "/create-import?tab=import&family=certificate";
    }

    const encMatch = /^(sym|rsa|ec|pqc|pgp|fpe|certificates)\/(encrypt|decrypt)$/.exec(clean);
    if (encMatch) {
        return `/crypto-studio?verb=${encMatch[2]}&family=${encMatch[1]}`;
    }

    const signMatch = /^(rsa|ec|pqc|pgp)\/(sign|verify)$/.exec(clean);
    if (signMatch) {
        return `/crypto-studio?verb=${signMatch[2]}&family=${signMatch[1]}`;
    }

    const kemMatch = /^pqc\/(encapsulate|decapsulate)$/.exec(clean);
    if (kemMatch) {
        return `/crypto-studio?verb=${kemMatch[1]}&family=pqc`;
    }

    if (clean === "mac/compute") {
        return "/crypto-studio?verb=mac&mode=compute";
    }

    if (clean === "mac/verify") {
        return "/crypto-studio?verb=mac&mode=verify";
    }

    if (clean === "sym/hash") {
        return "/crypto-studio?verb=hash";
    }

    const fallback = pathname.startsWith("/") ? `${pathname}${search}` : `/${pathname}${search}`;
    return fallback || "/locate";
}
