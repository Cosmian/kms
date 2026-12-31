import { Alert, Descriptions, Switch, Tag } from "antd";
import React, { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import HashMapDisplay from "../common/HashMapDisplay";

export interface CertificateSummary {
    subject: string;
    issuer: string;
    serial_hex: string;
    not_before_ms: number;
    not_after_ms: number;
}

const USAGE_MASK_FLAGS: ReadonlyArray<[number, string]> = [
    [0x0000_0001, "Sign"],
    [0x0000_0002, "Verify"],
    [0x0000_0004, "Encrypt"],
    [0x0000_0008, "Decrypt"],
    [0x0000_0010, "Wrap Key"],
    [0x0000_0020, "Unwrap Key"],
    [0x0000_0040, "Export"],
    [0x0000_0080, "MAC Generate"],
    [0x0000_0100, "MAC Verify"],
    [0x0000_0200, "Derive Key"],
    [0x0000_0800, "Key Agreement"],
    [0x0000_1000, "Certificate Sign"],
    [0x0000_2000, "CRL Sign"],
    [0x0010_0000, "Authenticate"],
    [0x0020_0000, "Unrestricted"],
];

function decodeUsageMask(raw: unknown): string {
    if (Array.isArray(raw)) {
        return raw.map(String).join(", ");
    }
    if (typeof raw === "string") {
        const num = Number(raw);
        if (Number.isNaN(num)) return raw;
        raw = num;
    }
    if (typeof raw !== "number" || !Number.isFinite(raw)) return String(raw ?? "");
    const names: string[] = [];
    for (const [bit, label] of USAGE_MASK_FLAGS) {
        if ((raw & bit) === bit) {
            names.push(label);
        }
    }
    return names.length > 0 ? names.join(", ") : `0x${raw.toString(16)}`;
}

function humanizeAttrKey(key: string): string {
    return key
        .replace(/_/g, " ")
        .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
        .replace(/\bId\b/g, "ID")
        .replace(/\bCrl\b/g, "CRL")
        .replace(/\bKmip\b/g, "KMIP")
        .replace(/^./, (c) => c.toUpperCase());
}

function getEntryProp(obj: unknown, key: string): unknown {
    if (obj instanceof Map) return obj.get(key);
    if (obj && typeof obj === "object") return (obj as Record<string, unknown>)[key];
    return undefined;
}

const DATE_KEYS = new Set([
    "InitialDate",
    "ActivationDate",
    "DeactivationDate",
    "ArchiveDate",
    "CompromiseDate",
    "CompromiseOccurrenceDate",
    "DestroyDate",
    "LastChangeDate",
    "OriginalCreationDate",
    "ProcessStartDate",
    "ProtectStopDate",
    "RotateDate",
    "initial_date",
    "activation_date",
    "deactivation_date",
    "archive_date",
    "last_change_date",
    "original_creation_date",
    "rotate_date",
]);

const IDENTITY_KEYS = new Set([
    "UniqueIdentifier",
    "ObjectType",
    "CryptographicAlgorithm",
    "CryptographicLength",
    "KeyFormatType",
    "CertificateType",
    "CertificateLength",
    "AlwaysSensitive",
    "Sensitive",
    "NeverExtractable",
    "Extractable",
    "object_type",
    "cryptographic_algorithm",
    "cryptographic_length",
    "key_format_type",
]);

const STATE_DATE_KEYS = new Set(["State", "state", "RevocationReason", ...DATE_KEYS]);

const LINK_KEYS = new Set(["Link", "public_key_id", "private_key_id", "certificate_id"]);

function formatTimestamp(val: unknown): string {
    if (typeof val === "number" && Number.isFinite(val)) {
        const ms = val > 1e11 ? val : val * 1000;
        return new Date(ms).toLocaleString();
    }
    if (typeof val === "string") {
        const asNum = Number(val);
        if (!Number.isNaN(asNum) && val.trim() !== "") {
            const ms = asNum > 1e11 ? asNum : asNum * 1000;
            return new Date(ms).toLocaleString();
        }
        return val;
    }
    return String(val ?? "");
}

function formatReadableValue(key: string, val: unknown, onInspectUid: (uid: string) => void): React.ReactNode {
    if (val == null || val === "") return null;
    if (key === "CryptographicUsageMask" || key === "cryptographic_usage_mask") {
        return decodeUsageMask(val);
    }
    if (DATE_KEYS.has(key)) {
        return formatTimestamp(val);
    }
    if (key === "Link" && Array.isArray(val)) {
        if (val.length === 0) return null;
        return (
            <div className="space-y-1">
                {val.map((item, idx) => {
                    const linkType = String(getEntryProp(item, "LinkType") ?? getEntryProp(item, "link_type") ?? "Link").replace(
                        /Link$/,
                        "",
                    );
                    const targetUid = String(
                        getEntryProp(item, "LinkedObjectIdentifier") ?? getEntryProp(item, "linked_object_identifier") ?? "",
                    );
                    return (
                        <div key={`${linkType}-${targetUid}-${idx}`} className="flex flex-wrap items-center gap-1.5 text-xs">
                            <span className="text-gray-500 dark:text-gray-400">{humanizeAttrKey(linkType)}:</span>
                            {targetUid ? (
                                <button
                                    type="button"
                                    className="font-mono text-xs underline text-left break-all cursor-pointer"
                                    onClick={() => onInspectUid(targetUid)}
                                >
                                    {targetUid}
                                </button>
                            ) : (
                                "—"
                            )}
                        </div>
                    );
                })}
            </div>
        );
    }
    if ((key === "public_key_id" || key === "private_key_id" || key === "certificate_id") && typeof val === "string") {
        return (
            <button
                type="button"
                className="font-mono text-xs underline text-left break-all cursor-pointer"
                onClick={() => onInspectUid(val)}
            >
                {val}
            </button>
        );
    }
    if ((key === "Tag" || key === "tags" || key === "user_tags") && Array.isArray(val)) {
        if (val.length === 0) return null;
        return (
            <div className="flex flex-wrap gap-1">
                {val.map((tagVal, idx) => (
                    <Tag key={`${String(tagVal)}-${idx}`} className="m-0">
                        {String(tagVal)}
                    </Tag>
                ))}
            </div>
        );
    }
    if ((key === "Attribute" || key === "vendor_attributes") && Array.isArray(val)) {
        if (val.length === 0) return null;
        return (
            <div className="space-y-1 text-xs font-mono break-all">
                {val.map((item, idx) => {
                    const vendor = getEntryProp(item, "VendorIdentification") ?? "cosmian";
                    const attrName = getEntryProp(item, "AttributeName") ?? "";
                    const rawAttrVal = getEntryProp(item, "AttributeValue");
                    const innerVal = getEntryProp(rawAttrVal, "_c") ?? rawAttrVal;
                    return (
                        <div key={`${String(attrName)}-${idx}`}>
                            {String(vendor)}:{String(attrName)} ={" "}
                            {typeof innerVal === "object" ? JSON.stringify(innerVal) : String(innerVal)}
                        </div>
                    );
                })}
            </div>
        );
    }
    if (Array.isArray(val)) {
        if (val.length === 0) return null;
        if (val.every((n) => typeof n === "number" && n >= 0 && n <= 255)) {
            return <code className="text-xs break-all">{(val as number[]).map((b) => b.toString(16).padStart(2, "0")).join("")}</code>;
        }
        return val.map((x) => (typeof x === "object" ? JSON.stringify(x) : String(x))).join(", ");
    }
    if (val instanceof Map) {
        const entries = Array.from(val.entries());
        if (entries.length === 0) return null;
        return entries.map(([k, v]) => `${String(k)}: ${String(v)}`).join(", ");
    }
    if (typeof val === "object") {
        return <code className="text-xs break-all">{JSON.stringify(val)}</code>;
    }
    return String(val);
}

interface LocateAttributesViewProps {
    data: Map<string, unknown>;
    certSummary?: CertificateSummary | null;
    certExportDenied?: boolean;
    onInspectUid: (uid: string) => void;
}

export const LocateAttributesView: React.FC<LocateAttributesViewProps> = ({ data, certSummary, certExportDenied, onInspectUid }) => {
    const { t } = useTranslation("locate");
    const [showRaw, setShowRaw] = useState(false);

    const groups = useMemo(() => {
        const identity: Array<[string, React.ReactNode]> = [];
        const stateDates: Array<[string, React.ReactNode]> = [];
        const links: Array<[string, React.ReactNode]> = [];
        const usage: Array<[string, React.ReactNode]> = [];

        for (const [k, rawVal] of data.entries()) {
            // Skip verbose raw byte arrays of X.509 issuer/serial when certSummary already shows them cleanly.
            if (certSummary && (k === "X_509CertificateIssuer" || k === "X_509CertificateSubject" || k === "X_509CertificateIdentifier")) {
                continue;
            }
            const rendered = formatReadableValue(k, rawVal, onInspectUid);
            if (rendered === null || rendered === "") continue;
            const label = humanizeAttrKey(k);
            if (IDENTITY_KEYS.has(k)) {
                identity.push([label, rendered]);
            } else if (STATE_DATE_KEYS.has(k)) {
                stateDates.push([label, rendered]);
            } else if (LINK_KEYS.has(k)) {
                links.push([label, rendered]);
            } else {
                usage.push([label, rendered]);
            }
        }

        return [
            { key: "identity", title: t("workspace.attributesActions.groupIdentity"), items: identity },
            { key: "stateDates", title: t("workspace.attributesActions.groupStateDates"), items: stateDates },
            { key: "links", title: t("workspace.attributesActions.groupLinks"), items: links },
            { key: "usage", title: t("workspace.attributesActions.groupUsage"), items: usage },
        ].filter((g) => g.items.length > 0);
    }, [certSummary, data, onInspectUid, t]);

    const isCertExpired = certSummary ? certSummary.not_after_ms < Date.now() : false;

    return (
        <div className="space-y-3">
            {certExportDenied && !certSummary && (
                <Alert
                    type="info"
                    showIcon
                    data-testid="locate-cert-export-hint"
                    message={t("workspace.attributesActions.certExportHint")}
                />
            )}
            {certSummary && (
                <div data-testid="locate-cert-summary" className="space-y-1.5">
                    <div className="text-xs font-semibold">{t("workspace.attributesActions.certTitle")}</div>
                    <Descriptions size="small" column={1} bordered>
                        <Descriptions.Item label={t("workspace.attributesActions.certValidFrom")}>
                            {new Date(certSummary.not_before_ms).toLocaleString()}
                        </Descriptions.Item>
                        <Descriptions.Item label={t("workspace.attributesActions.certExpires")}>
                            <span className="inline-flex flex-wrap items-center gap-1.5">
                                <span>{new Date(certSummary.not_after_ms).toLocaleString()}</span>
                                {isCertExpired && <Tag color="red">{t("workspace.attributesActions.certExpired")}</Tag>}
                            </span>
                        </Descriptions.Item>
                        <Descriptions.Item label={t("workspace.attributesActions.certSubject")}>
                            <span className="font-mono text-xs break-all">{certSummary.subject}</span>
                        </Descriptions.Item>
                        <Descriptions.Item label={t("workspace.attributesActions.certIssuer")}>
                            <span className="font-mono text-xs break-all">{certSummary.issuer}</span>
                        </Descriptions.Item>
                        <Descriptions.Item label={t("workspace.attributesActions.certSerialHex")}>
                            <code className="text-xs break-all">{certSummary.serial_hex}</code>
                        </Descriptions.Item>
                    </Descriptions>
                </div>
            )}

            {groups.map((group) => (
                <div key={group.key} className="space-y-1">
                    <div className="text-xs font-semibold text-gray-600 dark:text-gray-300">{group.title}</div>
                    <Descriptions size="small" column={1} bordered>
                        {group.items.map(([label, content]) => (
                            <Descriptions.Item key={label} label={label}>
                                {content}
                            </Descriptions.Item>
                        ))}
                    </Descriptions>
                </div>
            ))}

            <div className="flex items-center justify-between pt-1">
                <label className="text-xs text-gray-600 dark:text-gray-400 cursor-pointer flex items-center gap-2">
                    <Switch size="small" checked={showRaw} onChange={setShowRaw} data-testid="locate-attributes-raw-switch" />
                    <span>{t("workspace.attributesActions.showRaw")}</span>
                </label>
            </div>

            {showRaw && <HashMapDisplay data={data} />}
        </div>
    );
};
