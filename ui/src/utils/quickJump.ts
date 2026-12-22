import type { MenuItem } from "../menuItems";

/** Maximum number of rows rendered in the quick jump list. */
export const QUICK_JUMP_MAX_RESULTS = 50;

/**
 * Language-neutral search aliases per top-level menu section (algorithm, standard and tool names).
 * They are matched but never displayed, and they are inherited by every entry of the section.
 */
const SECTION_ALIASES: Readonly<Record<string, string>> = {
    sym: "aes chacha20 poly1305 gcm xts symmetric",
    rsa: "oaep pss pkcs1 pkcs8 asymmetric",
    ec: "ecdsa ecdh eddsa ed25519 x25519 curve25519 nist p-256 p-384 p-521 secp256k1",
    pqc: "ml-kem ml-dsa slh-dsa kyber dilithium sphincs post-quantum kem",
    cc: "covercrypt abe attribute-based",
    pgp: "gpg gnupg openpgp",
    mac: "hmac cmac",
    fpe: "ff1 ff3 format-preserving",
    tokenize: "anonymize anonymise mask noise pseudonymize",
    sd: "secret data seed password",
    "opaque-object": "opaque blob vendor",
    "derive-key": "kdf hkdf pbkdf2 derivation",
    certificates: "x509 pki ca crl csr pem der",
    attributes: "kmip attribute tag",
    "access-rights": "permission grant acl rbac authorization",
    inventory: "cbom cryptographic bill of materials",
    "hsm-status": "pkcs11 hardware security module slot",
    "server-health": "status uptime diagnostics monitoring",
    "support-bundle": "diagnostics logs troubleshooting",
    "kv-secrets": "vault key-value secret store",
    ssh: "openssh authorized-keys",
    "generate-password": "random passphrase",
    hyperscalers: "cloud byok kek",
};

/** One navigable destination of the quick jump, with its search fields pre-normalized. */
export interface QuickJumpEntry {
    /** Route path, without the leading slash and without the router basename. */
    key: string;
    /** Displayed (translated) leaf label. */
    label: string;
    /** Displayed (translated) ancestor labels, joined with " › ". Empty for top-level entries. */
    breadcrumb: string;
    labelSearch: string;
    breadcrumbSearch: string;
    keySearch: string;
    aliasSearch: string;
}

export interface QuickJumpResults {
    entries: QuickJumpEntry[];
    /** Number of matches before the result cap was applied. */
    total: number;
}

/** Lower-cases and strips diacritics so "Générer" is found by "gen" and "ÉC" by "ec". */
export function normalizeSearchText(text: string): string {
    return text.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();
}

const KEY_SEPARATORS = /[/_-]+/g;

/**
 * Flattens the navigable (leaf) entries of a menu tree in menu order.
 *
 * @param displayLabel returns the label as the sidebar shows it (translated unless `rawLabel`).
 * @param isEligible excludes leaves the caller cannot use (for example Create without the Create right).
 */
export function buildQuickJumpEntries(
    items: readonly MenuItem[],
    displayLabel: (item: MenuItem) => string,
    isEligible: (item: MenuItem) => boolean = () => true,
): QuickJumpEntry[] {
    const entries: QuickJumpEntry[] = [];
    const walk = (nodes: readonly MenuItem[], ancestors: readonly MenuItem[]): void => {
        for (const item of nodes) {
            if (item.children && item.children.length > 0) {
                walk(item.children, [...ancestors, item]);
                continue;
            }
            if (item.disabled || !isEligible(item)) continue;
            const label = displayLabel(item);
            const breadcrumb = ancestors.map(displayLabel).join(" › ");
            // Matching the English labels keeps "encrypt" working in every locale.
            const englishTrail = [...ancestors, item].map((node) => node.label).join(" ");
            const aliases = SECTION_ALIASES[(ancestors[0] ?? item).key] ?? "";
            entries.push({
                key: item.key,
                label,
                breadcrumb,
                labelSearch: normalizeSearchText(label),
                breadcrumbSearch: normalizeSearchText(breadcrumb),
                keySearch: normalizeSearchText(item.key.replace(KEY_SEPARATORS, " ")),
                aliasSearch: normalizeSearchText(`${englishTrail} ${aliases}`),
            });
        }
    };
    walk(items, []);
    return entries;
}

const isWordChar = (char: string | undefined): boolean => char !== undefined && /[\p{L}\p{N}]/u.test(char);

/** Position class of `token` in `field`: 2 = at a word start, 1 = elsewhere, 0 = absent. */
function matchKind(field: string, token: string): 0 | 1 | 2 {
    let from = 0;
    let found = false;
    for (;;) {
        const at = field.indexOf(token, from);
        if (at === -1) return found ? 1 : 0;
        if (!isWordChar(field[at - 1])) return 2;
        found = true;
        from = at + 1;
    }
}

function scoreToken(entry: QuickJumpEntry, token: string): number {
    if (entry.labelSearch === token) return 120;
    const label = matchKind(entry.labelSearch, token);
    if (label === 2) return entry.labelSearch.startsWith(token) ? 100 : 80;
    if (label === 1) return 60;
    const breadcrumb = matchKind(entry.breadcrumbSearch, token);
    if (breadcrumb > 0) return breadcrumb === 2 ? 40 : 30;
    const key = matchKind(entry.keySearch, token);
    if (key > 0) return key === 2 ? 25 : 20;
    const alias = matchKind(entry.aliasSearch, token);
    if (alias > 0) return alias === 2 ? 15 : 10;
    return 0;
}

/**
 * Ranks `entries` for `query`. Every whitespace-separated token must match somewhere
 * (accent- and case-insensitive); a word-start match in the label beats a match in the
 * breadcrumb, route key or aliases. Ties keep menu order. An empty query lists the top-level pages
 * (entries without breadcrumb), a short starting point rather than hundreds of nested actions.
 */
export function searchQuickJump(entries: readonly QuickJumpEntry[], query: string, limit = QUICK_JUMP_MAX_RESULTS): QuickJumpResults {
    const tokens = normalizeSearchText(query).split(/\s+/).filter(Boolean);
    if (tokens.length === 0) {
        const topLevel = entries.filter((entry) => entry.breadcrumb === "");
        const start = topLevel.length > 0 ? topLevel : entries;
        return { entries: start.slice(0, limit), total: start.length };
    }
    const ranked: { entry: QuickJumpEntry; score: number }[] = [];
    for (const entry of entries) {
        let score = 0;
        for (const token of tokens) {
            const tokenScore = scoreToken(entry, token);
            if (tokenScore === 0) {
                score = 0;
                break;
            }
            score += tokenScore;
        }
        if (score > 0) ranked.push({ entry, score });
    }
    // Array.prototype.sort is stable, so equal scores keep the menu order.
    ranked.sort((a, b) => b.score - a.score);
    return { entries: ranked.slice(0, limit).map((r) => r.entry), total: ranked.length };
}

interface HotkeyEvent {
    key: string;
    code: string;
    ctrlKey: boolean;
    metaKey: boolean;
    altKey: boolean;
    shiftKey: boolean;
    repeat: boolean;
}

/** True on macOS and iPadOS, where the shortcut is Cmd+K and Ctrl+K is the text "kill line". */
export function isApplePlatform(): boolean {
    if (typeof navigator === "undefined") return false;
    const uaData = (navigator as Navigator & { userAgentData?: { platform?: string } }).userAgentData;
    return /mac|iphone|ipad|ipod/i.test(uaData?.platform ?? navigator.platform ?? "");
}

/**
 * Detects Ctrl+K (Cmd+K on Apple platforms).
 *
 * `key` follows the keyboard layout; on layouts whose `key` is not a Latin letter (Cyrillic, Greek...)
 * the physical K key (`code`) is accepted so the shortcut still works.
 */
export function isQuickJumpHotkey(event: HotkeyEvent, apple: boolean): boolean {
    if (event.repeat || event.altKey || event.shiftKey) return false;
    const modifier = apple ? event.metaKey && !event.ctrlKey : event.ctrlKey && !event.metaKey;
    if (!modifier) return false;
    const key = event.key.toLowerCase();
    return key === "k" || (!/^[a-z]$/.test(key) && event.code === "KeyK");
}
