import { sendKmipRequest } from "./utils";
import * as wasm from "../wasm/pkg";

export type CryptoVerb = "encrypt" | "decrypt" | "sign" | "verify" | "encapsulate" | "decapsulate" | "mac" | "hash";

export type CryptoFamily = "sym" | "rsa" | "ec" | "pqc" | "pgp" | "fpe" | "certificates" | "other";

export interface KmsObjectSummary {
    uid: string;
    objectType: string;
    algorithm: string;
    length?: number;
    keyFormat?: string;
    state: string;
    meta: Record<string, unknown>;
    /** True when GetAttributes could not be read (e.g. operation-only RBAC grant); caller selects family manually. */
    metadataUnavailable?: boolean;
}

function getEntryField(entry: unknown, key: string): unknown {
    if (entry instanceof Map) return entry.get(key);
    if (entry && typeof entry === "object") return (entry as Record<string, unknown>)[key];
    return undefined;
}

/** True when KMIP vendor attributes carry `x-cosmian-disabled = true`. */
export function isObjectDisabled(meta?: Record<string, unknown>): boolean {
    if (!meta) return false;
    if (meta["disabled"] === true) return true;
    const candidates = [meta["vendor_attributes"], meta["Attribute"]];
    for (const list of candidates) {
        if (!Array.isArray(list)) continue;
        for (const item of list) {
            const name = getEntryField(item, "AttributeName") ?? getEntryField(item, "attribute_name");
            if (name !== "x-cosmian-disabled") continue;
            const rawVal = getEntryField(item, "AttributeValue") ?? getEntryField(item, "attribute_value");
            if (rawVal === true || rawVal === "true") return true;
            const inner = getEntryField(rawVal, "_c") ?? getEntryField(rawVal, "value");
            if (inner === true || inner === "true") return true;
        }
    }
    return false;
}

interface CapabilityDisabledReason {
    key:
        | "cryptoStudio.disabledNonFips"
        | "cryptoStudio.disabledUnsupportedType"
        | "cryptoStudio.disabledInactiveState"
        | "cryptoStudio.disabledKeyFlag";
    values: Record<string, string>;
}

export interface KeyCapabilities {
    verbs: CryptoVerb[];
    primaryVerb?: CryptoVerb;
    disabledReason?: CapabilityDisabledReason;
    family: CryptoFamily;
    /** True when MAC is restricted to verification because the key is Deactivated or Compromised. */
    macVerifyOnly?: boolean;
}

export interface StudioHandoff {
    id: number;
    textPayload?: string;
    fileBytes?: Uint8Array;
    fileName?: string;
    signatureText?: string;
    macTagHex?: string;
    macSubMode?: "compute" | "verify";
}

const SUMMARY_ATTRIBUTE_KEYS = [
    "object_type",
    "state",
    "tags",
    "user_tags",
    "vendor_attributes",
    "cryptographic_algorithm",
    "cryptographic_length",
    "key_format_type",
    "public_key_id",
    "private_key_id",
    "certificate_id",
];

/** Normalise a KMIP state enum value or string into its canonical English display key. */
function normalizeObjectState(raw: unknown): string {
    if (raw == null) return "Unknown";
    if (typeof raw === "object") {
        const inner = (raw as Record<string, unknown>).value;
        if (inner != null) return normalizeObjectState(inner);
    }
    const str = String(raw).trim();
    if (!str) return "Unknown";
    const num = Number(str);
    if (!Number.isNaN(num)) {
        switch (num) {
            case 1:
                return "Pre-Active";
            case 2:
                return "Active";
            case 3:
                return "Deactivated";
            case 4:
                return "Compromised";
            case 5:
                return "Destroyed";
            case 6:
                return "Destroyed Compromised";
            default:
                return str;
        }
    }
    const compact = str.toLowerCase().replace(/[\s_-]/g, "");
    switch (compact) {
        case "preactive":
            return "Pre-Active";
        case "active":
            return "Active";
        case "deactivated":
            return "Deactivated";
        case "compromised":
            return "Compromised";
        case "destroyed":
            return "Destroyed";
        case "destroyedcompromised":
            return "Destroyed Compromised";
        default:
            return str;
    }
}

/** Determine supported cryptographic verbs and family for a KMS object under the current FIPS posture. */
export function getKeyCapabilities(obj: KmsObjectSummary, isFips = true): KeyCapabilities {
    const type = obj.objectType.toLowerCase();
    const algo = obj.algorithm.toLowerCase();
    const fmt = (obj.keyFormat ?? "").toLowerCase();
    const stateNorm = obj.state.toLowerCase().replace(/[\s_-]/g, "");

    let family: CryptoFamily = "other";
    let verbs: CryptoVerb[] = [];

    if (type.includes("certificate")) {
        family = "certificates";
        verbs = ["encrypt"];
    } else if (type.includes("pgp")) {
        family = "pgp";
        if (isFips) {
            return {
                family,
                verbs: [],
                disabledReason: { key: "cryptoStudio.disabledNonFips", values: { family: "OpenPGP" } },
            };
        }
        const isPublicOnly = fmt.includes("public") && !fmt.includes("private") && !fmt.includes("secret");
        verbs = isPublicOnly ? ["encrypt", "verify"] : ["encrypt", "decrypt", "sign", "verify"];
    } else if (algo.includes("fpe")) {
        family = "fpe";
        if (isFips) {
            return {
                family,
                verbs: [],
                disabledReason: { key: "cryptoStudio.disabledNonFips", values: { family: "FPE" } },
            };
        }
        verbs = ["encrypt", "decrypt"];
    } else if (algo.includes("kem") || algo.includes("kyber")) {
        family = "pqc";
        verbs = type.includes("public") ? ["encapsulate", "encrypt"] : ["decapsulate", "decrypt"];
    } else if (algo.includes("lms") || algo.includes("hss")) {
        family = "pqc";
        if (isFips) {
            return {
                family,
                verbs: [],
                disabledReason: { key: "cryptoStudio.disabledNonFips", values: { family: "HSS/LMS" } },
            };
        }
        verbs = type.includes("public") ? ["verify"] : [];
    } else if (algo.includes("ml_dsa") || algo.includes("mldsa") || algo.includes("ml-dsa") || algo.includes("slh")) {
        family = "pqc";
        verbs = type.includes("public") ? ["verify"] : ["sign"];
    } else if (algo.includes("rsa")) {
        family = "rsa";
        verbs = type.includes("public") ? ["encrypt", "verify"] : ["decrypt", "sign"];
    } else if (algo.includes("ed25519") || algo.includes("ed448")) {
        family = "ec";
        verbs = type.includes("public") ? ["verify"] : ["sign"];
    } else if (algo.includes("x25519") || algo.includes("x448")) {
        family = "ec";
        if (isFips) {
            return {
                family,
                verbs: [],
                disabledReason: { key: "cryptoStudio.disabledNonFips", values: { family: obj.algorithm } },
            };
        }
        verbs = type.includes("public") ? ["encrypt"] : ["decrypt"];
    } else if (algo.includes("ec") || algo.includes("nist") || algo.includes("secp") || algo.includes("brainpool")) {
        family = "ec";
        verbs = type.includes("public") ? ["encrypt", "verify"] : ["decrypt", "sign"];
    } else if (type.includes("symmetric")) {
        family = "sym";
        if (isFips && (algo.includes("chacha") || algo.includes("camellia") || algo.includes("aria") || algo.includes("sm4"))) {
            return {
                family,
                verbs: [],
                disabledReason: { key: "cryptoStudio.disabledNonFips", values: { family: obj.algorithm } },
            };
        }
        verbs = algo.includes("hmac") || algo.includes("sha") ? ["mac"] : ["encrypt", "decrypt", "mac"];
    }

    if (verbs.length === 0) {
        return {
            verbs: [],
            family,
            disabledReason: {
                key: "cryptoStudio.disabledUnsupportedType",
                values: { objectType: obj.objectType || "Unknown" },
            },
        };
    }

    if (isObjectDisabled(obj.meta)) {
        return {
            verbs: [],
            family,
            disabledReason: {
                key: "cryptoStudio.disabledKeyFlag",
                values: {},
            },
        };
    }

    // Per KMIP lifecycle matrix: Decrypt, Decapsulate, Signature Verify, and MAC Verify are permitted on
    // Deactivated and Compromised keys; Encrypt, Encapsulate, Sign, and MAC Compute require Active.
    if (stateNorm === "deactivated" || stateNorm === "compromised") {
        const allowedVerbs = verbs.filter((v) => v === "decrypt" || v === "decapsulate" || v === "verify" || v === "mac");
        if (allowedVerbs.length === 0) {
            return {
                verbs: [],
                family,
                disabledReason: {
                    key: "cryptoStudio.disabledInactiveState",
                    values: { state: obj.state },
                },
            };
        }
        return {
            verbs: allowedVerbs,
            primaryVerb: allowedVerbs[0],
            family,
            ...(allowedVerbs.includes("mac") ? { macVerifyOnly: true } : {}),
        };
    }

    if (stateNorm !== "active" && stateNorm !== "unknown") {
        return {
            verbs: [],
            family,
            disabledReason: {
                key: "cryptoStudio.disabledInactiveState",
                values: { state: obj.state },
            },
        };
    }

    return { verbs, primaryVerb: verbs[0], family };
}

/** Return the linked counterpart key UID (Public -> Private or Private -> Public) when recorded in KMIP links. */
export function findCounterpartKeyUid(obj: KmsObjectSummary, nextVerb: CryptoVerb): string | undefined {
    if (nextVerb === "decrypt" || nextVerb === "decapsulate" || nextVerb === "sign") {
        const priv = obj.meta["private_key_id"];
        if (typeof priv === "string" && priv.length > 0) return priv;
        if (obj.uid.endsWith("_pk")) return obj.uid.slice(0, -3);
        return undefined;
    }
    if (nextVerb === "encrypt" || nextVerb === "encapsulate" || nextVerb === "verify") {
        const pub = obj.meta["public_key_id"];
        if (typeof pub === "string" && pub.length > 0) return pub;
        if (obj.uid.endsWith("_sk")) return `${obj.uid.slice(0, -3)}_pk`;
        return undefined;
    }
    return undefined;
}

/** Synthesize a fallback object summary for a manually chosen family when GetAttributes is unavailable. */
export function buildManualFamilySummary(uid: string, family: Exclude<CryptoFamily, "other">, verb: CryptoVerb): KmsObjectSummary {
    const needsPublic = verb === "encrypt" || verb === "encapsulate" || verb === "verify";
    switch (family) {
        case "sym":
            return { uid, objectType: "SymmetricKey", algorithm: "AES", state: "Active", meta: {}, metadataUnavailable: true };
        case "fpe":
            return { uid, objectType: "SymmetricKey", algorithm: "FPE_FF1", state: "Active", meta: {}, metadataUnavailable: true };
        case "rsa":
            return {
                uid,
                objectType: needsPublic ? "PublicKey" : "PrivateKey",
                algorithm: "RSA",
                state: "Active",
                meta: {},
                metadataUnavailable: true,
            };
        case "ec":
            return {
                uid,
                objectType: needsPublic ? "PublicKey" : "PrivateKey",
                algorithm: "EC",
                state: "Active",
                meta: {},
                metadataUnavailable: true,
            };
        case "pqc":
            return {
                uid,
                objectType: needsPublic ? "PublicKey" : "PrivateKey",
                algorithm: verb === "sign" || verb === "verify" ? "ML-DSA" : "ML-KEM",
                state: "Active",
                meta: {},
                metadataUnavailable: true,
            };
        case "pgp":
            return { uid, objectType: "PGPKey", algorithm: "PGP", state: "Active", meta: {}, metadataUnavailable: true };
        case "certificates":
            return { uid, objectType: "Certificate", algorithm: "X.509", state: "Active", meta: {}, metadataUnavailable: true };
    }
}

/** Fetch a single object's KMIP summary via GetAttributes on demand. */
export async function fetchObjectSummary(uid: string, serverUrl: string): Promise<KmsObjectSummary | null> {
    const trimmed = uid.trim();
    if (!trimmed || !serverUrl) return null;
    try {
        const req = wasm.get_attributes_ttlv_request(trimmed);
        const resp = await sendKmipRequest(req, serverUrl, { timeoutMs: 15_000 });
        if (!resp) return null;
        const parsed = await wasm.parse_get_attributes_ttlv_response(resp, SUMMARY_ATTRIBUTE_KEYS);
        const meta: Record<string, unknown> =
            parsed instanceof Map ? Object.fromEntries(parsed as Map<string, unknown>) : ((parsed ?? {}) as Record<string, unknown>);
        const rawLen = meta["cryptographic_length"];
        const length = typeof rawLen === "number" ? rawLen : rawLen != null && !Number.isNaN(Number(rawLen)) ? Number(rawLen) : undefined;
        return {
            uid: trimmed,
            objectType: typeof meta["object_type"] === "string" ? meta["object_type"] : "Unknown",
            algorithm: typeof meta["cryptographic_algorithm"] === "string" ? meta["cryptographic_algorithm"] : "N/A",
            length,
            keyFormat: typeof meta["key_format_type"] === "string" ? meta["key_format_type"] : undefined,
            state: normalizeObjectState(meta["state"]),
            meta,
        };
    } catch {
        return null;
    }
}
