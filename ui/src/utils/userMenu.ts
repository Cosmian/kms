import type { AuthMethod } from "./utils";

/** Methods whose identity comes from the UI session (`userId`) and that always offer Logout. */
export const SESSION_AUTH_METHODS: ReadonlySet<AuthMethod> = new Set(["JWT", "AUTH_VERIFIER", "AUTH_VERIFIER_SAML", "SPIFFE"]);

export interface CryptoOfficerStatus {
    enabled: boolean;
    users: string[];
    /** Subset of `users` that currently hold an active ceremony activation. */
    active_co_users: string[];
    custodians_count: number;
    require_ceremony: boolean;
    ceremony_activated: boolean;
    is_crypto_officer: boolean;
}

export type CryptoOfficerRoleState = "active" | "active-ceremony" | "ceremony-inactive" | "not-assigned" | null;

/**
 * Derive 1–2 uppercase initials from a username, email or SPIFFE ID, or `null` when no
 * alphanumeric characters are present (so the caller falls back to a generic user icon).
 */
export function userInitials(identity: string | null | undefined): string | null {
    const trimmed = identity?.trim();
    if (!trimmed) return null;

    // SPIFFE IDs ("spiffe://domain/ns/.../sa/web") or paths: use the last non-empty segment.
    let name = trimmed;
    if (name.includes("/")) {
        const segments = name.split("/").filter(Boolean);
        name = segments[segments.length - 1] ?? "";
    }
    if (name.includes("@")) {
        name = name.slice(0, name.indexOf("@"));
    }

    const parts = name
        .split(/[\s._-]+/)
        .map((part) => part.replace(/^[^\p{L}\p{N}]+/u, ""))
        .filter(Boolean);
    if (parts.length === 0) return null;

    const first = Array.from(parts[0])[0];
    if (!first) return null;
    if (parts.length === 1) return first.toLocaleUpperCase();

    const last = Array.from(parts[parts.length - 1])[0];
    return last ? `${first}${last}`.toLocaleUpperCase() : first.toLocaleUpperCase();
}

/**
 * Label for the header user button. A SPIFFE ID shows only its last path segment (the workload):
 * all IDs of a trust domain share the same prefix, so the start of the ID tells nobody apart within
 * the button width. The full ID stays in the menu and in the button's accessible name.
 */
export function userButtonLabel(identity: string): string {
    if (!/^spiffe:\/\//i.test(identity)) return identity;
    const segments = identity.slice("spiffe://".length).split("/").filter(Boolean);
    return segments.length > 1 ? segments[segments.length - 1] : identity;
}

/**
 * Type guard for `/access/crypto_officer/status` JSON payloads.
 */
export function isCryptoOfficerStatus(value: unknown): value is CryptoOfficerStatus {
    if (!value || typeof value !== "object" || Array.isArray(value)) return false;
    const candidate = value as Record<string, unknown>;
    return (
        typeof candidate.enabled === "boolean" &&
        typeof candidate.require_ceremony === "boolean" &&
        typeof candidate.is_crypto_officer === "boolean" &&
        Array.isArray(candidate.users)
    );
}

/**
 * Classify the caller's Crypto Officer state for the user menu checklist.
 * Returns `null` when the Crypto Officer feature is not configured on the server, still loading,
 * or could not be fetched.
 */
export function resolveCoRoleState(coStatus: CryptoOfficerStatus | null | undefined): CryptoOfficerRoleState {
    if (!coStatus || !coStatus.enabled) return null;
    if (coStatus.is_crypto_officer) {
        return coStatus.require_ceremony ? "active-ceremony" : "active";
    }
    return coStatus.users.length > 0 ? "ceremony-inactive" : "not-assigned";
}

/**
 * Matches `/access/privileged` on the server: true iff Crypto Officer users are configured and the
 * caller is one of them (`coStatus.users` is populated by the server only for CO candidates).
 * False while loading or after a failed request, like the Create row next to it.
 */
export function isPrivilegedUser(coStatus: CryptoOfficerStatus | null | undefined): boolean {
    return Boolean(coStatus?.enabled && (coStatus.is_crypto_officer || coStatus.users.length > 0));
}
