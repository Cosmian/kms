import { describe, expect, test } from "vitest";
import {
    isCryptoOfficerStatus,
    isPrivilegedUser,
    resolveCoRoleState,
    userButtonLabel,
    userInitials,
    type CryptoOfficerStatus,
} from "../../src/utils/userMenu";

const makeCoStatus = (overrides: Partial<CryptoOfficerStatus> = {}): CryptoOfficerStatus => ({
    enabled: true,
    users: [],
    active_co_users: [],
    custodians_count: 1,
    require_ceremony: false,
    ceremony_activated: false,
    is_crypto_officer: false,
    ...overrides,
});

describe("userInitials", () => {
    test.each([
        ["jean-baptiste.delacroix@eviden.com", "JD"],
        ["alice.smith@example.com", "AS"],
        ["admin@eviden.com", "A"],
        ["admin", "A"],
        ["spiffe://example.org/ns/default/sa/kms-operator", "KO"],
        ["spiffe://example.org/ns/default/sa/web", "W"],
        ["  éloïse.müller@corp.eu  ", "ÉM"],
        ["", null],
        ["   ", null],
        ["---@---", null],
        [null, null],
        [undefined, null],
    ])("%j -> %j", (input, expected) => {
        expect(userInitials(input)).toBe(expected);
    });
});

describe("userButtonLabel", () => {
    test.each([
        ["spiffe://prod.example.org/ns/key-management/sa/kms-operator", "kms-operator"],
        ["spiffe://cosmian-test-a.local/webui-demo-user/", "webui-demo-user"],
        ["SPIFFE://example.org/web", "web"],
        ["spiffe://example.org", "spiffe://example.org"],
        ["jean-baptiste.delacroix@eviden.com", "jean-baptiste.delacroix@eviden.com"],
        ["CN=owner/O=Acme", "CN=owner/O=Acme"],
        ["", ""],
    ])("%j -> %j", (input, expected) => {
        expect(userButtonLabel(input)).toBe(expected);
    });
});

describe("isCryptoOfficerStatus", () => {
    test("accepts valid payloads and rejects empty or malformed values", () => {
        expect(isCryptoOfficerStatus(makeCoStatus())).toBe(true);
        expect(isCryptoOfficerStatus({})).toBe(false);
        expect(isCryptoOfficerStatus(null)).toBe(false);
        expect(isCryptoOfficerStatus([])).toBe(false);
        expect(isCryptoOfficerStatus({ enabled: true, require_ceremony: false, is_crypto_officer: false })).toBe(false);
    });
});

describe("resolveCoRoleState & isPrivilegedUser", () => {
    test("returns null / false when Crypto Officer is not enabled on the server", () => {
        const disabled = makeCoStatus({ enabled: false });
        expect(resolveCoRoleState(disabled)).toBeNull();
        expect(isPrivilegedUser(disabled)).toBe(false);
    });

    test("distinguishes config-active, ceremony-active, ceremony-inactive and non-CO users", () => {
        expect(resolveCoRoleState(makeCoStatus({ is_crypto_officer: true, require_ceremony: false, users: ["a"] }))).toBe("active");
        expect(
            resolveCoRoleState(makeCoStatus({ is_crypto_officer: true, require_ceremony: true, ceremony_activated: true, users: ["a"] })),
        ).toBe("active-ceremony");
        expect(
            resolveCoRoleState(
                makeCoStatus({ is_crypto_officer: false, require_ceremony: true, ceremony_activated: false, users: ["a", "b"] }),
            ),
        ).toBe("ceremony-inactive");
        expect(resolveCoRoleState(makeCoStatus({ is_crypto_officer: false, require_ceremony: true, users: [] }))).toBe("not-assigned");
    });

    test("marks CO candidates as privileged and regular operators as non-privileged", () => {
        expect(isPrivilegedUser(makeCoStatus({ users: ["a"], is_crypto_officer: false }))).toBe(true);
        expect(isPrivilegedUser(makeCoStatus({ users: [], is_crypto_officer: false }))).toBe(false);
    });

    test("shows no role and no privilege while the status loads or after a failed request", () => {
        expect(resolveCoRoleState(undefined)).toBeNull();
        expect(resolveCoRoleState(null)).toBeNull();
        expect(isPrivilegedUser(undefined)).toBe(false);
        expect(isPrivilegedUser(null)).toBe(false);
    });
});
