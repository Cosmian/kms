import { Button, Card, Input, Segmented, Select } from "antd";
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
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
    getKeyCapabilities,
} from "../../utils/keyCapabilities";
import { setActiveStudioFamilyHint, setActiveStudioMacModeHint, verbSupportsFamily } from "../../utils/legacyUiBridge";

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

const STUDIO_FAMILIES_FIPS: readonly Exclude<CryptoFamily, "other">[] = ["sym", "rsa", "ec", "pqc", "certificates"];
const STUDIO_FAMILIES_NON_FIPS: readonly Exclude<CryptoFamily, "other">[] = ["sym", "rsa", "ec", "pqc", "pgp", "fpe", "certificates"];

const CryptoStudioPage: React.FC = () => {
    const { t } = useTranslation(["actions", "common"]);
    const { serverUrl } = useAuth();
    const isFips = useOutletContext<LayoutOutletContext | undefined>()?.isFips ?? true;
    const [searchParams, setSearchParams] = useSearchParams();

    const rawVerb = searchParams.get("verb");
    const urlVerb: CryptoVerb = rawVerb && (STUDIO_VERBS as readonly string[]).includes(rawVerb) ? (rawVerb as CryptoVerb) : "encrypt";
    const urlKey = searchParams.get("key") ?? "";
    const rawUrlFamily = searchParams.get("family");
    const allowedStudioFamilies = isFips ? STUDIO_FAMILIES_FIPS : STUDIO_FAMILIES_NON_FIPS;
    const urlFamily: Exclude<CryptoFamily, "other"> | undefined =
        rawUrlFamily && (allowedStudioFamilies as readonly string[]).includes(rawUrlFamily)
            ? (rawUrlFamily as Exclude<CryptoFamily, "other">)
            : undefined;
    const rawUrlMode = searchParams.get("mode");
    const urlMacMode: "compute" | "verify" | undefined =
        rawUrlMode === "verify" ? "verify" : rawUrlMode === "compute" ? "compute" : undefined;

    // Keep activeVerb in local state (mirrored to URL) so round-trip and verb switches commit
    // in the exact same React render pass as input updates (no router transition lag).
    const [activeVerb, setActiveVerb] = useState<CryptoVerb>(urlVerb);
    const [prevUrlVerb, setPrevUrlVerb] = useState<CryptoVerb>(urlVerb);
    if (urlVerb !== prevUrlVerb) {
        setPrevUrlVerb(urlVerb);
        setActiveVerb(urlVerb);
    }

    const [keyInput, setKeyInput] = useState<string>(urlKey);
    const [prevUrlKey, setPrevUrlKey] = useState<string>(urlKey);
    if (urlKey !== prevUrlKey) {
        setPrevUrlKey(urlKey);
        setKeyInput(urlKey);
    }
    const [resolvedObject, setResolvedObject] = useState<KmsObjectSummary | undefined>(undefined);
    const [resolving, setResolving] = useState<boolean>(false);
    const [manualFamily, setManualFamily] = useState<Exclude<CryptoFamily, "other">>(() =>
        urlFamily && verbSupportsFamily(urlVerb, urlFamily, isFips) ? urlFamily : defaultManualFamilyForVerb(urlVerb),
    );
    const [prevUrlFamily, setPrevUrlFamily] = useState(urlFamily);
    if (urlFamily !== prevUrlFamily) {
        setPrevUrlFamily(urlFamily);
        if (urlFamily && verbSupportsFamily(urlVerb, urlFamily, isFips)) {
            setManualFamily(urlFamily);
        }
    }
    const manualFamilyRef = useRef<Exclude<CryptoFamily, "other">>(manualFamily);
    manualFamilyRef.current = manualFamily;

    const [studioMacMode, setStudioMacMode] = useState<"compute" | "verify">(urlMacMode ?? "compute");
    const [prevUrlMacMode, setPrevUrlMacMode] = useState(urlMacMode);
    if (urlMacMode && urlMacMode !== prevUrlMacMode) {
        setPrevUrlMacMode(urlMacMode);
        setStudioMacMode(urlMacMode);
    }
    const studioMacModeRef = useRef<"compute" | "verify">(studioMacMode);
    studioMacModeRef.current = studioMacMode;

    const [handoff, setHandoff] = useState<StudioHandoff | null>(null);

    const syncUrl = useCallback(
        (
            nextVerb: CryptoVerb,
            nextKey?: string,
            opts?: { familyOverride?: Exclude<CryptoFamily, "other"> | null; macModeOverride?: "compute" | "verify" },
        ) => {
            const next = new URLSearchParams();
            next.set("verb", nextVerb);
            const candidateFamily = opts?.familyOverride !== undefined ? opts.familyOverride : urlFamily;
            if (candidateFamily && verbSupportsFamily(nextVerb, candidateFamily, isFips)) {
                next.set("family", candidateFamily);
            }
            if (nextVerb === "mac") {
                next.set("mode", opts?.macModeOverride ?? studioMacModeRef.current);
            }
            if (nextKey && nextKey.trim() && nextVerb !== "hash") {
                next.set("key", nextKey.trim());
            }
            setSearchParams(next, { replace: true });
        },
        [isFips, setSearchParams, urlFamily],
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
                const currentManual = manualFamilyRef.current;
                const fallbackFam = verbSupportsFamily(targetVerb, currentManual, isFips)
                    ? currentManual
                    : defaultManualFamilyForVerb(targetVerb);
                setManualFamily(fallbackFam);
                const fallback = buildManualFamilySummary(trimmed, fallbackFam, targetVerb);
                setResolvedObject(fallback);
                return fallback;
            } finally {
                setResolving(false);
            }
        },
        [isFips, serverUrl],
    );

    useEffect(() => {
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
        const expectedUid = keyInput.trim();
        if (!expectedUid || !resolvedObject || resolvedObject.uid !== expectedUid) {
            return undefined;
        }
        if (resolvedObject.metadataUnavailable) {
            return buildManualFamilySummary(resolvedObject.uid, manualFamily, activeVerb);
        }
        return resolvedObject;
    }, [activeVerb, keyInput, manualFamily, resolvedObject]);

    useEffect(() => {
        const fam = effectiveObject ? getKeyCapabilities(effectiveObject, isFips).family : undefined;
        setActiveStudioFamilyHint(fam === "other" ? undefined : fam);
    }, [effectiveObject, isFips]);

    useEffect(() => {
        setActiveStudioMacModeHint(studioMacMode);
    }, [studioMacMode]);

    useEffect(() => {
        return () => {
            setActiveStudioFamilyHint(undefined);
            setActiveStudioMacModeHint(undefined);
        };
    }, []);

    const handleEffectiveMacModeChange = useCallback(
        (nextMode: "compute" | "verify") => {
            studioMacModeRef.current = nextMode;
            setStudioMacMode(nextMode);
            setActiveStudioMacModeHint(nextMode);
            if (activeVerb === "mac" && urlMacMode !== nextMode) {
                syncUrl("mac", keyInput, { macModeOverride: nextMode });
            }
        },
        [activeVerb, keyInput, syncUrl, urlMacMode],
    );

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
            const currentObj = sourceObj ?? effectiveObject;
            const counterpartUid = currentObj ? findCounterpartKeyUid(currentObj, nextVerb) : undefined;
            const nextUid = counterpartUid ?? currentObj?.uid ?? keyInput.trim();
            setActiveVerb(nextVerb);
            setKeyInput(nextUid);
            setHandoff((prev) => ({ ...nextHandoff, id: (prev?.id ?? 0) + 1 }));
            syncUrl(nextVerb, nextUid);
        },
        [effectiveObject, keyInput, syncUrl],
    );

    return (
        <div className="p-2 sm:p-6 space-y-5 [&_.ant-card-body]:max-sm:p-3!" data-testid="crypto-studio-page">
            <div>
                <h1 className="text-2xl font-bold mb-2">{t("cryptoStudio.title")}</h1>
                <p className="text-gray-600 dark:text-gray-400 max-w-[72ch]">{t("cryptoStudio.subtitle")}</p>
            </div>

            <div>
                <Segmented
                    data-testid="studio-verb-segmented"
                    className="max-w-full [&_.ant-segmented-group]:flex-wrap"
                    value={activeVerb}
                    onChange={(val) => {
                        const next = val as CryptoVerb;
                        setActiveVerb(next);
                        setHandoff(null);
                        if (!verbSupportsFamily(next, manualFamilyRef.current, isFips)) {
                            setManualFamily(defaultManualFamilyForVerb(next));
                        }
                        syncUrl(next, keyInput);
                    }}
                    options={STUDIO_VERBS.map((v) => ({
                        value: v,
                        label: <span data-testid={`studio-verb-${v}`}>{t(`cryptoStudio.verb.${v}`)}</span>,
                    }))}
                />
            </div>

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
                                        onChange={(fam) => {
                                            setManualFamily(fam);
                                            syncUrl(activeVerb, keyInput, { familyOverride: fam });
                                        }}
                                    />
                                </div>
                            )}
                        </div>
                    )}

                    <CryptoActionPanel
                        object={activeVerb === "hash" ? undefined : effectiveObject}
                        keyId={keyInput}
                        verb={activeVerb}
                        initialMacSubMode={urlMacMode}
                        onEffectiveMacSubModeChange={handleEffectiveMacModeChange}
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
