import { afterEach, describe, expect, test } from "vitest";
import { getMenuItems } from "../../src/menuItems";
import {
    findMenuAncestorKeys,
    getLegacyMenuItems,
    resolveLegacyUiTarget,
    resolveModernUiTarget,
    setActiveStudioFamilyHint,
    setActiveStudioMacModeHint,
    verbSupportsFamily,
} from "../../src/utils/legacyUiBridge";
import {
    DEFAULT_VISIBLE_MODULES,
    buildSemanticSidebarGroups,
    getAvailableOptionalModules,
    loadVisibleSidebarModules,
    saveVisibleSidebarModules,
} from "../../src/utils/sidebarModules";

describe("legacyUiBridge and sidebarModules", () => {
    afterEach(() => {
        setActiveStudioFamilyHint(undefined);
        setActiveStudioMacModeHint(undefined);
    });

    test("resolveLegacyUiTarget maps Create / Import tabs and families (including FIPS guard)", () => {
        expect(resolveLegacyUiTarget("/create-import", "?tab=create&family=rsa", { isFips: true })).toEqual({
            path: "/rsa/keys/create",
            openKeys: ["rsa", "rsa/keys"],
        });
        expect(resolveLegacyUiTarget("/create-import", "?tab=import&family=certificate", { isFips: true })).toEqual({
            path: "/certificates/certs/import",
            openKeys: ["certificates", "certificates/certs"],
        });
        // Non-FIPS family falls back safely to sym when server is in FIPS mode
        expect(resolveLegacyUiTarget("/create-import", "?tab=create&family=pgp", { isFips: true })).toEqual({
            path: "/sym/keys/create",
            openKeys: ["sym", "sym/keys"],
        });
        expect(resolveLegacyUiTarget("/create-import", "?tab=create&family=pgp", { isFips: false })).toEqual({
            path: "/pgp/keys/create",
            openKeys: ["pgp", "pgp/keys"],
        });
    });

    test("resolveLegacyUiTarget maps Crypto Studio verbs and active key family hint", () => {
        setActiveStudioFamilyHint("ec");
        expect(resolveLegacyUiTarget("/crypto-studio", "?verb=sign&key=ec-1", { isFips: true })).toEqual({
            path: "/ec/sign",
            openKeys: ["ec"],
        });
        expect(resolveLegacyUiTarget("/crypto-studio", "?verb=encapsulate", { isFips: true })).toEqual({
            path: "/pqc/encapsulate",
            openKeys: ["pqc"],
        });
        expect(resolveLegacyUiTarget("/crypto-studio", "?verb=mac", { isFips: true })).toEqual({
            path: "/mac/compute",
            openKeys: ["mac"],
        });
        expect(resolveLegacyUiTarget("/crypto-studio", "?verb=hash", { isFips: true })).toEqual({
            path: "/sym/hash",
            openKeys: ["sym"],
        });
        // Non-FIPS family hint falls back to sym in FIPS mode
        setActiveStudioFamilyHint("fpe");
        expect(resolveLegacyUiTarget("/crypto-studio", "?verb=decrypt", { isFips: true })).toEqual({
            path: "/sym/decrypt",
            openKeys: ["sym"],
        });
        expect(resolveLegacyUiTarget("/crypto-studio", "?verb=decrypt", { isFips: false })).toEqual({
            path: "/fpe/decrypt",
            openKeys: ["fpe"],
        });
    });

    test("resolveModernUiTarget maps classic create/import/crypto routes back to unified workspaces and round-trips all 27 crypto pages", () => {
        expect(resolveModernUiTarget("/ec/keys/create")).toBe("/create-import?tab=create&family=ec");
        expect(resolveModernUiTarget("/sym/keys/import")).toBe("/create-import?tab=import&family=symmetric");
        expect(resolveModernUiTarget("/certificates/certs/import")).toBe("/create-import?tab=import&family=certificate");
        expect(resolveModernUiTarget("/rsa/verify")).toBe("/crypto-studio?verb=verify&family=rsa");
        expect(resolveModernUiTarget("/pqc/decapsulate")).toBe("/crypto-studio?verb=decapsulate&family=pqc");
        expect(resolveModernUiTarget("/mac/compute")).toBe("/crypto-studio?verb=mac&mode=compute");
        expect(resolveModernUiTarget("/mac/verify")).toBe("/crypto-studio?verb=mac&mode=verify");
        expect(resolveModernUiTarget("/sym/hash")).toBe("/crypto-studio?verb=hash");
        expect(resolveModernUiTarget("/azure/import-kek")).toBe("/azure/import-kek");

        const all27CryptoPages = [
            "/sym/encrypt",
            "/sym/decrypt",
            "/rsa/encrypt",
            "/rsa/decrypt",
            "/ec/encrypt",
            "/ec/decrypt",
            "/pqc/encrypt",
            "/pqc/decrypt",
            "/pgp/encrypt",
            "/pgp/decrypt",
            "/fpe/encrypt",
            "/fpe/decrypt",
            "/certificates/encrypt",
            "/certificates/decrypt",
            "/rsa/sign",
            "/rsa/verify",
            "/ec/sign",
            "/ec/verify",
            "/pqc/sign",
            "/pqc/verify",
            "/pgp/sign",
            "/pgp/verify",
            "/pqc/encapsulate",
            "/pqc/decapsulate",
            "/mac/compute",
            "/mac/verify",
            "/sym/hash",
        ];
        expect(all27CryptoPages).toHaveLength(27);

        for (const legacyPath of all27CryptoPages) {
            const modernUrl = resolveModernUiTarget(legacyPath);
            const [modernPathname, modernQuery = ""] = modernUrl.split("?");
            const backToLegacy = resolveLegacyUiTarget(modernPathname, modernQuery ? `?${modernQuery}` : "", {
                isFips: false,
            });
            expect(backToLegacy.path, `round-trip failed for ${legacyPath} -> ${modernUrl}`).toBe(legacyPath);
        }

        // Switching operations inside Crypto Studio preserves the family while the new verb supports it (X3).
        const switchVerbInStudio = (
            modernUrl: string,
            nextVerbs: readonly ("encrypt" | "decrypt" | "sign" | "verify" | "encapsulate" | "decapsulate" | "mac" | "hash")[],
            isFips = false,
        ) => {
            let current = new URLSearchParams(modernUrl.split("?")[1] ?? "");
            for (const nextVerb of nextVerbs) {
                const next = new URLSearchParams();
                next.set("verb", nextVerb);
                const fam = current.get("family") as Parameters<typeof verbSupportsFamily>[1] | null;
                if (fam && verbSupportsFamily(nextVerb, fam, isFips)) {
                    next.set("family", fam);
                }
                current = next;
            }
            return resolveLegacyUiTarget("/crypto-studio", `?${current.toString()}`, { isFips }).path;
        };

        expect(switchVerbInStudio(resolveModernUiTarget("/rsa/encrypt"), ["decrypt"])).toBe("/rsa/decrypt");
        expect(switchVerbInStudio(resolveModernUiTarget("/ec/sign"), ["verify"])).toBe("/ec/verify");
        expect(switchVerbInStudio(resolveModernUiTarget("/pqc/encrypt"), ["decrypt"])).toBe("/pqc/decrypt");
        expect(switchVerbInStudio(resolveModernUiTarget("/rsa/encrypt"), ["sign", "encrypt"])).toBe("/rsa/encrypt");
        expect(switchVerbInStudio(resolveModernUiTarget("/sym/encrypt"), ["sign"])).toBe("/rsa/sign");

        // While a key is loaded in Crypto Studio, the loaded key's family wins over the URL family hint (W5).
        setActiveStudioFamilyHint("rsa");
        expect(resolveLegacyUiTarget("/crypto-studio", "?verb=sign&family=ec", { isFips: false }).path).toBe("/rsa/sign");

        // Effective MAC sub-mode (including verify-only revoked HMAC keys) wins over default compute (W4).
        setActiveStudioMacModeHint("verify");
        expect(resolveLegacyUiTarget("/crypto-studio", "?verb=mac", { isFips: true }).path).toBe("/mac/verify");
    });

    test("findMenuAncestorKeys and getLegacyMenuItems preserve classic hierarchy while excluding unified pages", () => {
        const legacy = getLegacyMenuItems(getMenuItems({ isFips: false }));
        expect(legacy.some((i) => i.key === "create-import")).toBe(false);
        expect(legacy.some((i) => i.key === "crypto-studio")).toBe(false);
        expect(findMenuAncestorKeys(legacy, "azure/import-kek")).toEqual(["hyperscalers", "azure"]);
    });

    test("buildSemanticSidebarGroups and getAvailableOptionalModules enforce FIPS and server feature flags", () => {
        const fipsItems = getMenuItems({ isFips: true, features: { kv: false, hsm: false, google_cse: false, crypto_officer: false } });
        const availableFips = getAvailableOptionalModules(fipsItems).map((m) => m.def.key);
        expect(availableFips).not.toContain("cc");
        expect(availableFips).not.toContain("tokenize");
        expect(availableFips).toContain("mac");
        expect(availableFips).toContain("split-keys");

        const groups = buildSemanticSidebarGroups(fipsItems, DEFAULT_VISIBLE_MODULES, true);
        expect(groups.map((g) => g.id)).toEqual(["objects", "crypto", "integrations", "governance", "operations"]);
        expect(groups.find((g) => g.id === "objects")?.items.map((i) => i.key)).toEqual([
            "locate",
            "create-import",
            "certificates",
            "sd",
            "opaque-object",
        ]);
        expect(groups.find((g) => g.id === "governance")?.items.map((i) => i.key)).toEqual(["access-rights", "inventory"]);
    });

    test("loadVisibleSidebarModules rejects malformed or unknown localStorage entries cleanly", () => {
        const store = new Map<string, string>();
        const origGet = window.localStorage.getItem;
        const origSet = window.localStorage.setItem;
        window.localStorage.getItem = (k: string) => store.get(k) ?? null;
        window.localStorage.setItem = (k: string, v: string) => {
            store.set(k, v);
        };
        try {
            expect(loadVisibleSidebarModules()).toEqual([...DEFAULT_VISIBLE_MODULES]);
            store.set("sidebarVisibleModules", "{corrupted-json");
            expect(loadVisibleSidebarModules()).toEqual([...DEFAULT_VISIBLE_MODULES]);
            saveVisibleSidebarModules(["ssh", "not-a-real-module"]);
            expect(loadVisibleSidebarModules()).toEqual(["ssh"]);
        } finally {
            window.localStorage.getItem = origGet;
            window.localStorage.setItem = origSet;
        }
    });
});
