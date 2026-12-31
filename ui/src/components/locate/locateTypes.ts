import { getKeyCapabilities, isObjectDisabled, type KmsObjectSummary } from "../../utils/keyCapabilities";

export { isObjectDisabled };

interface LocateObjectMeta {
    object_type?: string;
    state?: string;
    tags?: string[];
    user_tags?: string[];
    cryptographic_algorithm?: string;
    cryptographic_length?: number;
    key_format_type?: string;
    public_key_id?: string;
    private_key_id?: string;
    certificate_id?: string;
    initial_date?: number;
    activation_date?: number;
    deactivation_date?: number;
    archive_date?: number;
    rotate_name?: string;
    rotate_interval?: number;
    rotate_offset?: number;
    rotate_generation?: number;
    rotate_date?: number;
    hsm?: boolean;
}

export interface LocateObjectRow {
    object_id: string;
    state?: string;
    attributes?: {
        ObjectType?: string;
        KeyFormatType?: string;
    };
    meta?: LocateObjectMeta & Record<string, unknown>;
    enriched?: boolean;
}

export type LocatePanelTab = "crypto" | "attributes" | "rotation" | "access" | "lifecycle";

export const formatLocateUnixDate = (unixMs: number): string => {
    const d = new Date(unixMs);
    return d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
};

export function rowToObjectSummary(row: LocateObjectRow): KmsObjectSummary {
    return {
        uid: row.object_id,
        objectType: row.attributes?.ObjectType || row.meta?.object_type || "Unknown",
        algorithm: (row.meta?.cryptographic_algorithm as string | undefined) ?? "",
        length: row.meta?.cryptographic_length as number | undefined,
        keyFormat: row.attributes?.KeyFormatType ?? (row.meta?.key_format_type as string | undefined),
        state: row.state ?? "Unknown",
        meta: (row.meta ?? {}) as Record<string, unknown>,
    };
}

export function normalizeLocateState(raw: string | undefined): string {
    if (!raw) return "Unknown";
    const compact = raw.toLowerCase().replace(/[\s_-]/g, "");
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
            return raw;
    }
}

export function isPreActiveState(raw: string | undefined): boolean {
    return normalizeLocateState(raw) === "Pre-Active";
}

export function stateTagColor(state: string | undefined): string {
    switch (normalizeLocateState(state)) {
        case "Active":
            return "green";
        case "Pre-Active":
            return "gold";
        case "Deactivated":
            return "orange";
        case "Compromised":
        case "Destroyed":
        case "Destroyed Compromised":
            return "red";
        default:
            return "default";
    }
}

export type LocateStateI18nKey =
    | "state.preActive"
    | "state.active"
    | "state.deactivated"
    | "state.compromised"
    | "state.destroyed"
    | "state.destroyedCompromised"
    | "state.unknown";

export function stateI18nKey(state: string | undefined): LocateStateI18nKey {
    switch (normalizeLocateState(state)) {
        case "Pre-Active":
            return "state.preActive";
        case "Active":
            return "state.active";
        case "Deactivated":
            return "state.deactivated";
        case "Compromised":
            return "state.compromised";
        case "Destroyed":
            return "state.destroyed";
        case "Destroyed Compromised":
            return "state.destroyedCompromised";
        default:
            return "state.unknown";
    }
}

export function resolveExportPath(row: LocateObjectRow, isFips: boolean): string | null {
    if (isObjectDisabled(row.meta)) return null;
    const summary = rowToObjectSummary(row);
    const { family } = getKeyCapabilities(summary, isFips);
    switch (family) {
        case "sym":
            return "/sym/keys/export";
        case "rsa":
            return "/rsa/keys/export";
        case "ec":
            return "/ec/keys/export";
        case "pqc":
            return "/pqc/keys/export";
        case "pgp":
            return "/pgp/keys/export";
        case "fpe":
            return "/fpe/keys/export";
        case "certificates":
            return "/certificates/certs/export";
        default:
            return null;
    }
}

export type DisableToggleAction = "disable" | "enable" | null;

/** Choose Disable vs Enable strictly from the `x-cosmian-disabled` vendor attribute, never from KMIP State. */
export function resolveDisableToggleAction(row: LocateObjectRow): DisableToggleAction {
    const st = normalizeLocateState(row.state);
    if (st === "Destroyed" || st === "Destroyed Compromised") return null;
    if (isObjectDisabled(row.meta)) return "enable";
    const ot = row.attributes?.ObjectType ?? row.meta?.object_type;
    const isKey = ot === "SymmetricKey" || ot === "PrivateKey" || ot === "PublicKey" || ot === "SplitKey";
    if (isKey && st === "Active") return "disable";
    return null;
}

export function supportsRotationOrRekey(row: LocateObjectRow, isFips: boolean): boolean {
    const ot = row.attributes?.ObjectType ?? row.meta?.object_type;
    if (ot !== "SymmetricKey" && ot !== "PrivateKey") return false;
    const summary = { ...rowToObjectSummary(row), state: "Active", meta: {} };
    const { family } = getKeyCapabilities(summary, isFips);
    return family === "sym" || family === "rsa" || family === "ec" || family === "pqc";
}

export type RevokeDialogMode = "all" | "compromise-only" | null;

/** Follow `documentation/docs/kmip_support/lifecycle.md`: Active allows all reasons; Pre-Active and Deactivated allow only compromise reasons; Compromised/Destroyed disallow Revoke. */
export function revokeModeForRow(row: LocateObjectRow): RevokeDialogMode {
    switch (normalizeLocateState(row.state)) {
        case "Active":
            return "all";
        case "Pre-Active":
        case "Deactivated":
            return "compromise-only";
        default:
            return null;
    }
}

/** Destroy is accepted on Pre-Active, Deactivated, and Compromised objects, and refused on Active (must revoke first). */
export function canDestroyRow(row: LocateObjectRow): boolean {
    switch (normalizeLocateState(row.state)) {
        case "Pre-Active":
        case "Deactivated":
        case "Compromised":
            return true;
        default:
            return false;
    }
}

export type ObjectNounKind = "key" | "certificate" | "object";

export function objectNounKind(row: LocateObjectRow): ObjectNounKind {
    const ot = row.attributes?.ObjectType ?? row.meta?.object_type;
    if (ot === "Certificate") return "certificate";
    if (ot === "SymmetricKey" || ot === "PrivateKey" || ot === "PublicKey" || ot === "SplitKey" || ot === "PGPKey") {
        return "key";
    }
    return "object";
}

/** Return the linked key UID ONLY for asymmetric key pairs (server Revoke cascades across PrivateKey <-> PublicKey, never from Certificate). */
export function pairedKeyUid(row: LocateObjectRow): string | undefined {
    const ot = row.attributes?.ObjectType ?? row.meta?.object_type;
    if (ot !== "PrivateKey" && ot !== "PublicKey") return undefined;
    const pub = row.meta?.public_key_id;
    if (typeof pub === "string" && pub.length > 0 && pub !== row.object_id) return pub;
    const priv = row.meta?.private_key_id;
    if (typeof priv === "string" && priv.length > 0 && priv !== row.object_id) return priv;
    return undefined;
}

export type ActiveColumnFilters = Record<string, ReadonlyArray<string | number | boolean> | null | undefined>;

export function matchesColumnFilterValue(
    colKey: string,
    filterVal: string | number | boolean,
    row: LocateObjectRow,
    naLabel: string,
): boolean {
    const normalizeKft = (s: string) => s.toLowerCase().replace(/[\s_-]+/g, "");
    switch (colKey) {
        case "object_type":
            return (row.attributes?.ObjectType || naLabel) === filterVal;
        case "cryptographic_algorithm":
            return row.meta?.cryptographic_algorithm === filterVal;
        case "key_format_type": {
            const kft = row.attributes?.KeyFormatType ?? (row.meta?.key_format_type as string | undefined);
            if (filterVal === naLabel) return !kft;
            return kft ? normalizeKft(kft) === normalizeKft(String(filterVal)) : false;
        }
        case "state":
            return (row.state ?? "Unknown") === filterVal;
        default:
            return true;
    }
}

export function rowMatchesColumnFilters(row: LocateObjectRow, filters: ActiveColumnFilters, naLabel: string): boolean {
    for (const [colKey, values] of Object.entries(filters)) {
        if (!Array.isArray(values) || values.length === 0) continue;
        if (!values.some((v) => matchesColumnFilterValue(colKey, v, row, naLabel))) {
            return false;
        }
    }
    return true;
}
