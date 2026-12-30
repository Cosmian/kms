import { Button, Card, Input, Segmented, Select } from "antd";
import React, { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { useOutletContext, useSearchParams } from "react-router-dom";
import LocateButton from "../../components/common/LocateButton";
import CryptoActionPanel from "../../components/crypto/CryptoActionPanel";
import type { LayoutOutletContext } from "../../components/layout/NonFipsRoute";
import { useAuth } from "../../contexts/useAuth";
import {
    type CryptoFamily,
    type CryptoVerb,
    type KmsObjectSummary,
    type StudioHandoff,
    buildManualFamilySummary,
    fetchObjectSummary,
    findCounterpartKeyUid,
} from "../../utils/keyCapabilities";

const STUDIO_VERBS: readonly CryptoVerb[] = ["encrypt", "decrypt", "sign", "verify", "encapsulate", "decapsulate", "mac", "hash"];

function locateObjectTypeForVerb(verb: CryptoVerb): string | undefined {
    switch (verb) {
        case "encapsulate":
            return "PublicKey";
        case "decapsulate":
            return "PrivateKey";
        case "mac":
            return "SymmetricKey";
        default:
            return undefined;
    }
}

function defaultManualFamilyForVerb(verb: CryptoVerb): Exclude<CryptoFamily, "other"> {
    switch (verb) {
        case "encapsulate":
        case "decapsulate":
            return "pqc";
        case "sign":
        case "verify":
            return "rsa";
        default:
            return "sym";
    }
}

const CryptoStudioPage: React.FC = () => {
    const { t } = useTranslation(["actions", "common"]);
    const { serverUrl } = useAuth();
    const isFips = useOutletContext<LayoutOutletContext | undefined>()?.isFips ?? true;
    const [searchParams, setSearchParams] = useSearchParams();

    const rawVerb = searchParams.get("verb");
    const activeVerb: CryptoVerb = rawVerb && (STUDIO_VERBS as readonly string[]).includes(rawVerb) ? (rawVerb as CryptoVerb) : "encrypt";
    const urlKey = searchParams.get("key") ?? "";

    const [keyInput, setKeyInput] = useState<string>(urlKey);
    const [resolvedObject, setResolvedObject] = useState<KmsObjectSummary | undefined>(undefined);
    const [resolving, setResolving] = useState<boolean>(false);
    const [manualFamily, setManualFamily] = useState<Exclude<CryptoFamily, "other">>(defaultManualFamilyForVerb(activeVerb));
    const [handoff, setHandoff] = useState<StudioHandoff | null>(null);

    const syncUrl = useCallback(
        (nextVerb: CryptoVerb, nextKey?: string) => {
            const next = new URLSearchParams();
            next.set("verb", nextVerb);
            if (nextKey && nextKey.trim() && nextVerb !== "hash") {
                next.set("key", nextKey.trim());
            }
            setSearchParams(next, { replace: true });
        },
        [setSearchParams],
    );

    const resolveKey = useCallback(
        async (uid: string, targetVerb: CryptoVerb): Promise<KmsObjectSummary | undefined> => {
            const trimmed = uid.trim();
            if (!trimmed) {
                setResolvedObject(undefined);
                return undefined;
            }
            setResolving(true);
            try {
                const fetched = await fetchObjectSummary(trimmed, serverUrl);
                if (fetched) {
                    setResolvedObject(fetched);
                    return fetched;
                }
                const fallbackFam = defaultManualFamilyForVerb(targetVerb);
                setManualFamily(fallbackFam);
                const fallback = buildManualFamilySummary(trimmed, fallbackFam, targetVerb);
                setResolvedObject(fallback);
                return fallback;
            } finally {
                setResolving(false);
            }
        },
        [serverUrl],
    );

    useEffect(() => {
        setKeyInput(urlKey);
        if (!urlKey || activeVerb === "hash") {
            if (!urlKey) setResolvedObject(undefined);
            return;
        }
        if (resolvedObject && resolvedObject.uid === urlKey && !resolvedObject.metadataUnavailable) {
            return;
        }
        void resolveKey(urlKey, activeVerb);
    }, [activeVerb, resolveKey, resolvedObject, urlKey]);

    const handleEnsureObject = useCallback(async (): Promise<KmsObjectSummary | undefined> => {
        const trimmed = keyInput.trim();
        if (!trimmed) return undefined;
        if (resolvedObject && resolvedObject.uid === trimmed) {
            return resolvedObject.metadataUnavailable ? buildManualFamilySummary(trimmed, manualFamily, activeVerb) : resolvedObject;
        }
        syncUrl(activeVerb, trimmed);
        return resolveKey(trimmed, activeVerb);
    }, [activeVerb, keyInput, manualFamily, resolveKey, resolvedObject, syncUrl]);

    const effectiveObject = useMemo(() => {
        const expectedUid = keyInput.trim() || urlKey.trim();
        if (!resolvedObject || (expectedUid && resolvedObject.uid !== expectedUid)) {
            return undefined;
        }
        if (resolvedObject.metadataUnavailable) {
            return buildManualFamilySummary(resolvedObject.uid, manualFamily, activeVerb);
        }
        return resolvedObject;
    }, [activeVerb, keyInput, manualFamily, resolvedObject, urlKey]);

    const manualFamilyOptions = useMemo(() => {
        const opts: { value: Exclude<CryptoFamily, "other">; label: string }[] = [
            { value: "sym", label: t("createImport.familySym") },
            { value: "rsa", label: t("createImport.familyRsa") },
            { value: "ec", label: t("createImport.familyEc") },
            { value: "pqc", label: t("createImport.familyPqc") },
            { value: "certificates", label: t("createImport.familyCertificate") },
        ];
        if (!isFips) {
            opts.push({ value: "pgp", label: t("createImport.familyPgp") }, { value: "fpe", label: t("createImport.familyFpe") });
        }
        return opts;
    }, [isFips, t]);

    const handleRoundTrip = useCallback(
        (nextVerb: CryptoVerb, nextHandoff: Omit<StudioHandoff, "id">, sourceObj?: KmsObjectSummary) => {
            setHandoff((prev) => ({ ...nextHandoff, id: (prev?.id ?? 0) + 1 }));
            const currentObj = sourceObj ?? effectiveObject;
            const counterpartUid = currentObj ? findCounterpartKeyUid(currentObj, nextVerb) : undefined;
            const nextUid = counterpartUid ?? currentObj?.uid ?? keyInput.trim();
            setKeyInput(nextUid);
            syncUrl(nextVerb, nextUid);
        },
        [effectiveObject, keyInput, syncUrl],
    );

    return (
        <div className="p-6 space-y-5" data-testid="crypto-studio-page">
            <div>
                <h1 className="text-2xl font-bold mb-2">{t("cryptoStudio.title")}</h1>
                <p className="text-gray-600 dark:text-gray-400 max-w-[72ch]">{t("cryptoStudio.subtitle")}</p>
            </div>

            <Segmented
                data-testid="studio-verb-segmented"
                className="max-w-full [&_.ant-segmented-group]:flex-wrap"
                value={activeVerb}
                onChange={(val) => {
                    setHandoff(null);
                    syncUrl(val as CryptoVerb, keyInput);
                }}
                options={STUDIO_VERBS.map((v) => ({
                    value: v,
                    label: <span data-testid={`studio-verb-${v}`}>{t(`cryptoStudio.verb.${v}`)}</span>,
                }))}
            />

            <Card>
                <div className="space-y-5">
                    {activeVerb !== "hash" && (
                        <div className="space-y-2 pb-4 border-b border-gray-200 dark:border-gray-700">
                            <label className="block text-sm font-medium" htmlFor="studio-key-id-input">
                                {t("common:objectId")}
                            </label>
                            <div className="flex flex-wrap items-center gap-2">
                                <Input
                                    id="studio-key-id-input"
                                    data-testid="studio-key-id-input"
                                    className="w-full sm:w-auto sm:flex-1 min-w-0"
                                    value={keyInput}
                                    onChange={(e) => setKeyInput(e.target.value)}
                                    onPressEnter={() => {
                                        syncUrl(activeVerb, keyInput);
                                        void resolveKey(keyInput, activeVerb);
                                    }}
                                    placeholder={t("cryptoStudio.keyIdPlaceholder")}
                                />
                                <Button
                                    loading={resolving}
                                    onClick={() => {
                                        syncUrl(activeVerb, keyInput);
                                        void resolveKey(keyInput, activeVerb);
                                    }}
                                    data-testid="studio-load-key-btn"
                                >
                                    {t("cryptoStudio.loadKey")}
                                </Button>
                                <LocateButton
                                    objectType={locateObjectTypeForVerb(activeVerb)}
                                    onSelect={(uid) => {
                                        setHandoff(null);
                                        setKeyInput(uid);
                                        syncUrl(activeVerb, uid);
                                    }}
                                />
                            </div>

                            {effectiveObject && !effectiveObject.metadataUnavailable && (
                                <p className="text-xs text-gray-600 dark:text-gray-400" data-testid="studio-key-metadata">
                                    {[
                                        effectiveObject.objectType,
                                        effectiveObject.algorithm !== "N/A" ? effectiveObject.algorithm : null,
                                        effectiveObject.length ? `${effectiveObject.length} bits` : null,
                                        effectiveObject.state,
                                    ]
                                        .filter(Boolean)
                                        .join(" · ")}
                                </p>
                            )}

                            {effectiveObject?.metadataUnavailable && (
                                <div className="flex flex-wrap items-center gap-2 pt-1">
                                    <span className="text-xs text-gray-600 dark:text-gray-400">{t("cryptoStudio.manualFamilyHint")}</span>
                                    <Select
                                        size="small"
                                        data-testid="studio-manual-family-select"
                                        value={manualFamily}
                                        options={manualFamilyOptions}
                                        onChange={setManualFamily}
                                    />
                                </div>
                            )}
                        </div>
                    )}

                    <CryptoActionPanel
                        object={activeVerb === "hash" ? undefined : effectiveObject}
                        verb={activeVerb}
                        hideVerbSelector
                        onEnsureObject={handleEnsureObject}
                        onRoundTrip={handleRoundTrip}
                        handoff={handoff}
                    />
                </div>
            </Card>
        </div>
    );
};

export default CryptoStudioPage;
