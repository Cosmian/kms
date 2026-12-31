import { describe, expect, test } from "vitest";
import { buildFpeAuthenticatedData, parseFpeTweakHex } from "../../src/utils/fpe";
import {
    type KmsObjectSummary,
    buildManualFamilySummary,
    findCounterpartKeyUid,
    getKeyCapabilities,
    isObjectDisabled,
} from "../../src/utils/keyCapabilities";

const makeObj = (overrides: Partial<KmsObjectSummary>): KmsObjectSummary => ({
    uid: "key-1",
    objectType: "SymmetricKey",
    algorithm: "AES",
    length: 256,
    state: "Active",
    meta: {},
    ...overrides,
});

describe("getKeyCapabilities", () => {
    test("maps active FIPS-approved symmetric, asymmetric, KEM, signature, and certificate objects", () => {
        expect(getKeyCapabilities(makeObj({}), true)).toEqual({
            family: "sym",
            verbs: ["encrypt", "decrypt", "mac"],
            primaryVerb: "encrypt",
        });

        // KEM keeps Encapsulate / Decapsulate distinct and primary ahead of hybrid Encrypt / Decrypt.
        expect(getKeyCapabilities(makeObj({ objectType: "PublicKey", algorithm: "ML-KEM-768" }), true)).toEqual({
            family: "pqc",
            verbs: ["encapsulate", "encrypt"],
            primaryVerb: "encapsulate",
        });
        expect(getKeyCapabilities(makeObj({ objectType: "PrivateKey", algorithm: "ML-KEM-768" }), true)).toEqual({
            family: "pqc",
            verbs: ["decapsulate", "decrypt"],
            primaryVerb: "decapsulate",
        });

        expect(getKeyCapabilities(makeObj({ objectType: "PrivateKey", algorithm: "RSA" }), true).verbs).toEqual(["decrypt", "sign"]);
        expect(getKeyCapabilities(makeObj({ objectType: "PublicKey", algorithm: "Ed25519" }), true).verbs).toEqual(["verify"]);
        expect(getKeyCapabilities(makeObj({ objectType: "Certificate", algorithm: "RSA" }), true).verbs).toEqual(["encrypt"]);
    });

    test("blocks non-FIPS families when isFips is true and enables them when isFips is false", () => {
        const pgp = makeObj({ objectType: "PGPKey", algorithm: "Ed25519" });
        expect(getKeyCapabilities(pgp, true).disabledReason).toEqual({
            key: "cryptoStudio.disabledNonFips",
            values: { family: "OpenPGP" },
        });
        expect(getKeyCapabilities(pgp, false).verbs).toEqual(["encrypt", "decrypt", "sign", "verify"]);

        const fpe = makeObj({ objectType: "SymmetricKey", algorithm: "FPE_FF1" });
        expect(getKeyCapabilities(fpe, true).disabledReason?.key).toBe("cryptoStudio.disabledNonFips");
        expect(getKeyCapabilities(fpe, false).verbs).toEqual(["encrypt", "decrypt"]);

        const x25519 = makeObj({ objectType: "PublicKey", algorithm: "X25519" });
        expect(getKeyCapabilities(x25519, true).disabledReason?.key).toBe("cryptoStudio.disabledNonFips");
        expect(getKeyCapabilities(x25519, false).verbs).toEqual(["encrypt"]);

        const chacha = makeObj({ objectType: "SymmetricKey", algorithm: "ChaCha20" });
        expect(getKeyCapabilities(chacha, true).disabledReason?.key).toBe("cryptoStudio.disabledNonFips");
        expect(getKeyCapabilities(chacha, false).verbs).toEqual(["encrypt", "decrypt", "mac"]);
    });

    test("restricts public-only OpenPGP keys and rejects inactive or non-crypto objects", () => {
        const pubPgp = makeObj({ objectType: "PGPKey", algorithm: "Ed25519", keyFormat: "pgp-public" });
        expect(getKeyCapabilities(pubPgp, false).verbs).toEqual(["encrypt", "verify"]);

        const preActive = makeObj({ state: "Pre-Active" });
        expect(getKeyCapabilities(preActive, true).disabledReason).toEqual({
            key: "cryptoStudio.disabledInactiveState",
            values: { state: "Pre-Active" },
        });

        const secretData = makeObj({ objectType: "SecretData", algorithm: "N/A" });
        expect(getKeyCapabilities(secretData, false).disabledReason).toEqual({
            key: "cryptoStudio.disabledUnsupportedType",
            values: { objectType: "SecretData" },
        });

        // Unknown state (e.g. operation-only RBAC grant without GetAttributes) stays runnable.
        const unknownState = makeObj({ state: "Unknown" });
        expect(getKeyCapabilities(unknownState, true).disabledReason).toBeUndefined();
    });

    test("F7: allows Decrypt, Decapsulate, Signature Verify, and MAC Verify on Deactivated and Compromised keys while blocking Encrypt/Sign/Encapsulate", () => {
        const deactSym = getKeyCapabilities(makeObj({ state: "Deactivated" }), true);
        expect(deactSym.disabledReason).toBeUndefined();
        expect(deactSym.verbs).toEqual(["decrypt", "mac"]);
        expect(deactSym.primaryVerb).toBe("decrypt");
        expect(deactSym.macVerifyOnly).toBe(true);

        const compRsaPriv = getKeyCapabilities(makeObj({ objectType: "PrivateKey", algorithm: "RSA", state: "Compromised" }), true);
        expect(compRsaPriv.disabledReason).toBeUndefined();
        expect(compRsaPriv.verbs).toEqual(["decrypt"]);

        const deactRsaPub = getKeyCapabilities(makeObj({ objectType: "PublicKey", algorithm: "RSA", state: "Deactivated" }), true);
        expect(deactRsaPub.disabledReason).toBeUndefined();
        expect(deactRsaPub.verbs).toEqual(["verify"]);

        const deactKemPriv = getKeyCapabilities(makeObj({ objectType: "PrivateKey", algorithm: "ML-KEM-768", state: "Deactivated" }), true);
        expect(deactKemPriv.disabledReason).toBeUndefined();
        expect(deactKemPriv.verbs).toEqual(["decapsulate", "decrypt"]);

        // Public KEM key only supports encapsulate/encrypt, so Deactivated leaves 0 permitted verbs.
        const deactKemPub = getKeyCapabilities(makeObj({ objectType: "PublicKey", algorithm: "ML-KEM-768", state: "Deactivated" }), true);
        expect(deactKemPub.verbs).toEqual([]);
        expect(deactKemPub.disabledReason?.key).toBe("cryptoStudio.disabledInactiveState");

        const disabledMeta = {
            vendor_attributes: [
                new Map<string, unknown>([
                    ["AttributeName", "x-cosmian-disabled"],
                    [
                        "AttributeValue",
                        new Map<string, unknown>([
                            ["_t", "Boolean"],
                            ["_c", true],
                        ]),
                    ],
                ]),
            ],
        };
        expect(isObjectDisabled(disabledMeta)).toBe(true);
        expect(isObjectDisabled({})).toBe(false);
        expect(getKeyCapabilities(makeObj({ meta: disabledMeta }), true).disabledReason?.key).toBe("cryptoStudio.disabledKeyFlag");
    });
});

describe("findCounterpartKeyUid & buildManualFamilySummary", () => {
    test("resolves KMIP linked keys and conventional _pk / _sk suffixes in both directions", () => {
        const pub = makeObj({
            uid: "pair_pk",
            objectType: "PublicKey",
            meta: { private_key_id: "linked-priv" },
        });
        expect(findCounterpartKeyUid(pub, "decrypt")).toBe("linked-priv");
        expect(findCounterpartKeyUid({ ...pub, meta: {} }, "decapsulate")).toBe("pair");

        const priv = makeObj({
            uid: "pair_sk",
            objectType: "PrivateKey",
            meta: { public_key_id: "linked-pub" },
        });
        expect(findCounterpartKeyUid(priv, "verify")).toBe("linked-pub");
        expect(findCounterpartKeyUid({ ...priv, meta: {} }, "verify")).toBe("pair_pk");
    });

    test("synthesizes public vs private manual summaries by verb", () => {
        expect(buildManualFamilySummary("k1", "pqc", "encapsulate").objectType).toBe("PublicKey");
        expect(buildManualFamilySummary("k1", "pqc", "decapsulate").objectType).toBe("PrivateKey");
        expect(buildManualFamilySummary("k1", "rsa", "sign").objectType).toBe("PrivateKey");
        expect(buildManualFamilySummary("k1", "rsa", "verify").objectType).toBe("PublicKey");
    });
});

describe("FPE shared helpers", () => {
    test("encodes text, integer, and float authenticated data and validates hex tweaks", () => {
        const dec = new TextDecoder();
        expect(dec.decode(buildFpeAuthenticatedData("text", "numeric"))).toBe("numeric");
        expect(JSON.parse(dec.decode(buildFpeAuthenticatedData("integer", "hexa_decimal")))).toEqual({
            type: "integer",
            alphabet: "hexa_decimal",
        });
        expect(JSON.parse(dec.decode(buildFpeAuthenticatedData("float")))).toEqual({ type: "float" });

        const errs = { evenHexError: "even", hexCharsError: "hex" };
        expect(Array.from(parseFpeTweakHex("0aFF", errs))).toEqual([0x0a, 0xff]);
        expect(() => parseFpeTweakHex("abc", errs)).toThrow("even");
        expect(() => parseFpeTweakHex("00\0a", errs)).toThrow("hex");
        expect(() => parseFpeTweakHex("zz11", errs)).toThrow("hex");
    });
});
