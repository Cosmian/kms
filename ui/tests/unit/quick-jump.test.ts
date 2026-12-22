import { describe, expect, test } from "vitest";

import type { MenuItem } from "../../src/menuItems";
import { buildQuickJumpEntries, isQuickJumpHotkey, normalizeSearchText, searchQuickJump } from "../../src/utils/quickJump";

const MENU: MenuItem[] = [
    { key: "locate", label: "Locate" },
    { key: "inventory", label: "Inventory" },
    {
        key: "sym",
        label: "Symmetric",
        children: [
            {
                key: "sym/keys",
                label: "Keys",
                children: [
                    { key: "sym/keys/create", label: "Create" },
                    { key: "sym/keys/rekey", label: "Re-Key" },
                ],
            },
            { key: "sym/encrypt", label: "Encrypt" },
        ],
    },
    {
        key: "pqc",
        label: "Post-Quantum",
        rawLabel: true,
        children: [
            { key: "pqc/encapsulate", label: "Encapsulate" },
            { key: "pqc/disabled", label: "Disabled page", disabled: true },
        ],
    },
    {
        key: "certificates",
        label: "Certificates",
        children: [{ key: "certificates/certs/generate-csr", label: "Generate CSR" }],
    },
];

const identity = (item: MenuItem) => item.label;
const entries = buildQuickJumpEntries(MENU, identity);
const keysFor = (query: string) => searchQuickJump(entries, query).entries.map((entry) => entry.key);

describe("buildQuickJumpEntries", () => {
    test("keeps only navigable leaves, in menu order, with their translated breadcrumb", () => {
        expect(entries.map((entry) => entry.key)).toEqual([
            "locate",
            "inventory",
            "sym/keys/create",
            "sym/keys/rekey",
            "sym/encrypt",
            "pqc/encapsulate",
            "certificates/certs/generate-csr",
        ]);
        expect(entries.find((entry) => entry.key === "sym/keys/create")?.breadcrumb).toBe("Symmetric › Keys");
        expect(entries.find((entry) => entry.key === "locate")?.breadcrumb).toBe("");
    });

    test("skips disabled leaves and leaves rejected by the eligibility predicate", () => {
        const withoutCreate = buildQuickJumpEntries(MENU, identity, (item) => !item.key.endsWith("/create"));
        expect(withoutCreate.map((entry) => entry.key)).not.toContain("sym/keys/create");
        expect(withoutCreate.map((entry) => entry.key)).toContain("sym/keys/rekey");
        expect(entries.map((entry) => entry.key)).not.toContain("pqc/disabled");
    });

    test("uses the display label for what is shown but still searches the English labels", () => {
        const french = buildQuickJumpEntries(MENU, (item) => (item.key === "sym/encrypt" ? "Chiffrer" : item.label));
        const encrypt = french.find((entry) => entry.key === "sym/encrypt");
        expect(encrypt?.label).toBe("Chiffrer");
        expect(searchQuickJump(french, "encrypt").entries.map((entry) => entry.key)).toEqual(["sym/encrypt"]);
        expect(searchQuickJump(french, "chiffrer").entries.map((entry) => entry.key)).toEqual(["sym/encrypt"]);
    });
});

describe("searchQuickJump", () => {
    test("lists only the top-level pages for an empty or blank query", () => {
        expect(keysFor("")).toEqual(["locate", "inventory"]);
        expect(keysFor("   ")).toEqual(["locate", "inventory"]);
    });

    test("falls back to every entry when no entry is top-level", () => {
        const nested = buildQuickJumpEntries([MENU[2]], identity);
        expect(searchQuickJump(nested, "").entries).toHaveLength(nested.length);
    });

    test("requires every token to match and ignores case and accents", () => {
        expect(keysFor("KEYS create")).toEqual(["sym/keys/create"]);
        expect(keysFor("create zzz")).toEqual([]);
        expect(normalizeSearchText("Générer ÉC")).toBe("generer ec");
        const accented = buildQuickJumpEntries([{ key: "gen", label: "Générer une clé" }], identity);
        expect(searchQuickJump(accented, "generer cle").entries).toHaveLength(1);
    });

    test("ranks a label match above a breadcrumb match, and a word start above a substring", () => {
        // "Symmetric" matches the breadcrumb of three entries, "Encrypt" is a label.
        expect(keysFor("encrypt")[0]).toBe("sym/encrypt");
        const ranked = buildQuickJumpEntries(
            [
                { key: "a", label: "Rekey" },
                { key: "b", label: "Keys" },
            ],
            identity,
        );
        expect(searchQuickJump(ranked, "key").entries.map((entry) => entry.key)).toEqual(["b", "a"]);
    });

    test("finds entries through language-neutral aliases and route keys", () => {
        expect(keysFor("ml-kem")).toEqual(["pqc/encapsulate"]);
        expect(keysFor("aes")).toEqual(expect.arrayContaining(["sym/encrypt", "sym/keys/create"]));
        expect(keysFor("x509")).toEqual(["certificates/certs/generate-csr"]);
        expect(keysFor("rekey")).toEqual(["sym/keys/rekey"]);
    });

    test("ranks a word start in any field above a match inside a word", () => {
        const menu: MenuItem[] = [
            { key: "sym", label: "Symmetric", children: [{ key: "sym/decrypt", label: "Decrypt" }] },
            { key: "ec", label: "Elliptic Curve", children: [{ key: "ec/keys/create", label: "Create" }] },
            { key: "recertify", label: "ReCertify" },
            { key: "certificates", label: "Certificates", children: [{ key: "certificates/certs/export", label: "Export" }] },
        ];
        const ranked = (query: string) => searchQuickJump(buildQuickJumpEntries(menu, identity), query).entries.map((entry) => entry.key);
        // "ec" starts the route key of the Elliptic Curve pages but sits inside "Decrypt".
        expect(ranked("ec")).toEqual(["ec/keys/create", "sym/decrypt", "recertify"]);
        // "cert" starts the "Certificates" breadcrumb but sits inside "ReCertify".
        expect(ranked("cert")).toEqual(["certificates/certs/export", "recertify"]);
    });

    test("keeps menu order between equal scores", () => {
        expect(keysFor("symmetric")).toEqual(["sym/keys/create", "sym/keys/rekey", "sym/encrypt"]);
    });

    test("caps the rows but reports the real match count", () => {
        const many = buildQuickJumpEntries(
            Array.from({ length: 120 }, (_, index) => ({ key: `page/${index}`, label: `Page ${index}` })),
            identity,
        );
        const result = searchQuickJump(many, "page");
        expect(result.entries).toHaveLength(50);
        expect(result.total).toBe(120);
        expect(searchQuickJump(many, "page", 5).entries).toHaveLength(5);
    });

    test("regex metacharacters in the query are plain text", () => {
        expect(keysFor("(")).toEqual([]);
        expect(keysFor(".*")).toEqual([]);
    });
});

describe("isQuickJumpHotkey", () => {
    const press = (overrides: Partial<Parameters<typeof isQuickJumpHotkey>[0]>) => ({
        key: "k",
        code: "KeyK",
        ctrlKey: true,
        metaKey: false,
        altKey: false,
        shiftKey: false,
        repeat: false,
        ...overrides,
    });

    test("accepts Ctrl+K off Apple platforms, in either letter case", () => {
        expect(isQuickJumpHotkey(press({}), false)).toBe(true);
        expect(isQuickJumpHotkey(press({ key: "K" }), false)).toBe(true);
    });

    test("accepts Cmd+K on Apple platforms and leaves Ctrl+K to the text editing bindings", () => {
        expect(isQuickJumpHotkey(press({ ctrlKey: false, metaKey: true }), true)).toBe(true);
        expect(isQuickJumpHotkey(press({}), true)).toBe(false);
        expect(isQuickJumpHotkey(press({ ctrlKey: false, metaKey: true }), false)).toBe(false);
    });

    test("rejects other modifiers, key repeat and other keys", () => {
        expect(isQuickJumpHotkey(press({ ctrlKey: false }), false)).toBe(false);
        expect(isQuickJumpHotkey(press({ shiftKey: true }), false)).toBe(false);
        expect(isQuickJumpHotkey(press({ altKey: true }), false)).toBe(false);
        expect(isQuickJumpHotkey(press({ repeat: true }), false)).toBe(false);
        expect(isQuickJumpHotkey(press({ key: "j", code: "KeyJ" }), false)).toBe(false);
    });

    test("falls back to the physical K key only when the layout produces no Latin letter", () => {
        expect(isQuickJumpHotkey(press({ key: "л", code: "KeyK" }), false)).toBe(true);
        expect(isQuickJumpHotkey(press({ key: "л", code: "KeyL" }), false)).toBe(false);
        // Dvorak: the key labelled K sits elsewhere and reports key "k".
        expect(isQuickJumpHotkey(press({ key: "k", code: "KeyV" }), false)).toBe(true);
        // A Latin letter on the physical K position (Dvorak "v") is not K.
        expect(isQuickJumpHotkey(press({ key: "v", code: "KeyK" }), false)).toBe(false);
    });
});
