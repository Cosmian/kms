import type { MenuItem } from "../menuItems";

/** Maximum number of rows rendered in the quick jump list. */
export const QUICK_JUMP_MAX_RESULTS = 50;

/**
 * Language-neutral search aliases per top-level menu section (algorithm, standard and tool names).
 * They are matched but never displayed, and they are inherited by every entry of the section.
 */
const SECTION_ALIASES: Readonly<Record<string, string>> = {
    "create-import": "create import key keypair generate new aes chacha20 rsa ec ecdsa ed25519 pqc ml-kem ml-dsa slh-dsa",
    "crypto-studio":
        "encrypt decrypt sign verify encapsulate decapsulate mac hash hmac sha256 kem key aes gcm rsa oaep pss ec ecdsa pqc ml-kem ml-dsa",
    archive: "archive cold storage",
    recover: "recover restore archive",
    events: "webhook notification subscription",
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

const LEAF_ALIASES: Readonly<Record<string, string>> = {
    "certificates/certs/certify": "create issue sign",
    "certificates/certs/generate-csr": "create request",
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
            const aliases = [SECTION_ALIASES[(ancestors[0] ?? item).key], LEAF_ALIASES[item.key]].filter(Boolean).join(" ");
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

/** True when no letter or digit comes right before `at` (a whole code point, not half a surrogate pair). */
const startsWord = (field: string, at: number): boolean => !/[\p{L}\p{N}]$/u.test(field.slice(0, at));

/** Index of `token` in `field`: the first occurrence at a word start, else the first one; -1 when absent. */
function findToken(field: string, token: string): number {
    if (!token) return -1;
    let first = -1;
    for (let at = field.indexOf(token); at !== -1; at = field.indexOf(token, at + 1)) {
        if (startsWord(field, at)) return at;
        if (first === -1) first = at;
    }
    return first;
}

/** Position class of `token` in `field`: 2 = at a word start, 1 = elsewhere, 0 = absent. */
function matchKind(field: string, token: string): 0 | 1 | 2 {
    const at = findToken(field, token);
    if (at === -1) return 0;
    return startsWord(field, at) ? 2 : 1;
}

// [at a word start, inside a word] per field, label first. Any word start outranks any match
// inside a word: "ec" lists the Elliptic Curve pages (route key "ec/...") before "Decrypt".
const FIELD_SCORES = [
    [80, 40],
    [70, 30],
    [60, 20],
    [50, 10],
] as const;

function scoreToken(entry: QuickJumpEntry, token: string): number {
    if (entry.labelSearch === token) return 120;
    if (entry.labelSearch.startsWith(token)) return 100;
    let best = 0;
    [entry.labelSearch, entry.breadcrumbSearch, entry.keySearch, entry.aliasSearch].forEach((field, index) => {
        const kind = matchKind(field, token);
        if (kind > 0) best = Math.max(best, FIELD_SCORES[index][kind === 2 ? 0 : 1]);
    });
    return best;
}

/** The query split into folded tokens, as the search matches them. */
export function queryTokens(query: string): string[] {
    return normalizeSearchText(query).split(/\s+/).filter(Boolean);
}

/**
 * Ranks `entries` for `query`. Every whitespace-separated token must match somewhere
 * (accent- and case-insensitive); a match at a word start beats one inside a word, and the label
 * beats the breadcrumb, route key and aliases. Ties keep menu order. An empty query lists the top-level pages
 * (entries without breadcrumb), a short starting point rather than hundreds of nested actions.
 */
export function searchQuickJump(entries: readonly QuickJumpEntry[], query: string, limit = QUICK_JUMP_MAX_RESULTS): QuickJumpResults {
    const tokens = queryTokens(query);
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
        if (score > 0) {
            // Rank the primary unified workspaces ahead of individual per-family pages when both match.
            const unifiedBoost = entry.key === "create-import" || entry.key === "crypto-studio" ? 75 : 0;
            ranked.push({ entry, score: score + unifiedBoost });
        }
    }
    // Array.prototype.sort is stable, so equal scores keep the menu order.
    ranked.sort((a, b) => b.score - a.score);
    return { entries: ranked.slice(0, limit).map((r) => r.entry), total: ranked.length };
}

/** `[start, end)` of a displayed string, in UTF-16 units. */
export type MatchRange = readonly [start: number, end: number];

/**
 * Folds `text` exactly like {@link normalizeSearchText} and keeps for every folded unit the bounds
 * of the displayed character it comes from, so a match found in the folded text can be shown on
 * the displayed one ("gen" on "Gén" of "Générer").
 */
function foldWithBounds(text: string): { folded: string; starts: number[]; ends: number[] } {
    let stripped = "";
    const starts: number[] = [];
    const ends: number[] = [];
    let at = 0;
    for (const char of text) {
        const piece = char.normalize("NFD").replace(/\p{M}/gu, "");
        // A combining accent folds to nothing: it stays with the letter before it.
        if (piece === "" && ends.length > 0) ends[ends.length - 1] = at + char.length;
        for (let i = 0; i < piece.length; i++) {
            starts.push(at);
            ends.push(at + char.length);
        }
        stripped += piece;
        at += char.length;
    }
    // Lowercased as a whole, like the search (final sigma); without accents it keeps its length.
    return { folded: stripped.toLowerCase(), starts, ends };
}

function mergeRanges(ranges: MatchRange[]): MatchRange[] {
    const merged: [number, number][] = [];
    for (const [start, end] of [...ranges].sort((a, b) => a[0] - b[0])) {
        const last = merged[merged.length - 1];
        if (last && start <= last[1]) last[1] = Math.max(last[1], end);
        else merged.push([start, end]);
    }
    return merged;
}

/**
 * The parts of a displayed `text` (a label or a breadcrumb) that match the query `tokens`: for
 * every token, its first occurrence at a word start, else its first occurrence, as the ranking
 * counts it. Tokens matched only by hidden text (route key, aliases, English labels) show nothing.
 */
export function matchRanges(text: string, tokens: readonly string[]): MatchRange[] {
    const { folded, starts, ends } = foldWithBounds(text);
    const ranges: MatchRange[] = [];
    for (const token of tokens) {
        const at = findToken(folded, token);
        if (at !== -1) ranges.push([starts[at], ends[at + token.length - 1]]);
    }
    return mergeRanges(ranges);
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
