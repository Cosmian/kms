import type { UiFeatures } from "./uiConfig";

export interface CryptoOfficerStatus {
    enabled: boolean;
    users: string[];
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
 * Returns `null` when the Crypto Officer feature is not configured on the server (or still loading).
 */
export function resolveCoRoleState(
    coStatus: CryptoOfficerStatus | null | undefined,
    features?: UiFeatures | null,
): CryptoOfficerRoleState {
    if (coStatus) {
        if (!coStatus.enabled) return null;
        if (coStatus.is_crypto_officer) {
            return coStatus.require_ceremony ? "active-ceremony" : "active";
        }
        if (coStatus.users.length > 0 || features?.crypto_officer === true) {
            return "ceremony-inactive";
        }
        return "not-assigned";
    }
    // Only fall back to `/ui/config` when `/access/crypto_officer/status` failed (`null`),
    // never while it is still loading (`undefined`).
    if (coStatus === null && features?.crypto_officer === true) {
        return "active";
    }
    return null;
}

/**
 * Matches `/access/privileged` on the server: true iff Crypto Officer users are configured and the
 * caller is one of them (`coStatus.users` is populated by the server only for CO candidates).
 */
export function isPrivilegedUser(coStatus: CryptoOfficerStatus | null | undefined, features?: UiFeatures | null): boolean {
    if (coStatus) {
        return coStatus.enabled && (coStatus.is_crypto_officer || coStatus.users.length > 0);
    }
    return coStatus === null && features?.crypto_officer === true;
}
