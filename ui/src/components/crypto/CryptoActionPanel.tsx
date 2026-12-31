import {
    CheckCircleOutlined,
    ClearOutlined,
    CloseCircleOutlined,
    CopyOutlined,
    DownloadOutlined,
    EyeInvisibleOutlined,
    EyeOutlined,
    InboxOutlined,
    SwapOutlined,
} from "@ant-design/icons";
import { Alert, Button, Input, Segmented, Select, Space, Switch, Upload, message } from "antd";
import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useOutletContext } from "react-router-dom";
import { HEX_BYTES_PATTERN, type MacType, useMacOptions } from "../../actions/MAC/macParams";
import type { LayoutOutletContext } from "../layout/NonFipsRoute";
import { useAuth } from "../../contexts/useAuth";
import { buildFpeAuthenticatedData, type FpeDataType, parseFpeTweakHex } from "../../utils/fpe";
import { unpackKemEncapsulation } from "../../utils/kem";
import { kemDemDecrypt, kemDemEncrypt, parseKemDem } from "../../utils/kemDem";
import {
    type CryptoFamily,
    type CryptoVerb,
    type KmsObjectSummary,
    type StudioHandoff,
    getKeyCapabilities,
} from "../../utils/keyCapabilities";
import {
    MAX_UPLOAD_SIZE_BYTES,
    decodeUploadedSignature,
    downloadFile,
    extractSignatureBytes,
    formatFileSize,
    hexToBytes,
    sendKmipRequest,
} from "../../utils/utils";
import * as wasm from "../../wasm/pkg";

interface CryptoActionPanelProps {
    object?: KmsObjectSummary;
    keyId?: string;
    verb?: CryptoVerb;
    initialMacSubMode?: "compute" | "verify";
    onEffectiveMacSubModeChange?: (mode: "compute" | "verify") => void;
    onVerbChange?: (verb: CryptoVerb) => void;
    onEnsureObject?: () => Promise<KmsObjectSummary | undefined>;
    onRoundTrip?: (nextVerb: CryptoVerb, handoff: Omit<StudioHandoff, "id">, sourceObject?: KmsObjectSummary) => void;
    handoff?: StudioHandoff | null;
    compact?: boolean;
    hideVerbSelector?: boolean;
}

type SymMode =
    | "AesGcm"
    | "AesGcmSiv"
    | "AesCbc"
    | "Chacha20Poly1305"
    | "AesXts"
    | "AesCtr"
    | "AesCfb"
    | "AesOfb"
    | "AesCcm"
    | "CamelliaCbc"
    | "AriaCbc"
    | "AriaGcm"
    | "Sm4Cbc";

type RsaMode = "CkmRsaPkcsOaep" | "CkmRsaAesKeyWrap" | "CkmRsaPkcs";
type RsaHash = "Sha256" | "Sha384" | "Sha512" | "Sha224" | "Sha1";

const SYM_MODES: readonly { label: string; value: SymMode; fips: boolean }[] = [
    { label: "AES-GCM", value: "AesGcm", fips: true },
    { label: "AES-CBC", value: "AesCbc", fips: true },
    { label: "AES-GCM-SIV", value: "AesGcmSiv", fips: false },
    { label: "ChaCha20-Poly1305", value: "Chacha20Poly1305", fips: false },
    { label: "AES-XTS", value: "AesXts", fips: false },
    { label: "AES-CTR", value: "AesCtr", fips: false },
    { label: "AES-CFB", value: "AesCfb", fips: false },
    { label: "AES-OFB", value: "AesOfb", fips: false },
    { label: "AES-CCM", value: "AesCcm", fips: false },
    { label: "Camellia-CBC", value: "CamelliaCbc", fips: false },
    { label: "ARIA-CBC", value: "AriaCbc", fips: false },
    { label: "ARIA-GCM", value: "AriaGcm", fips: false },
    { label: "SM4-CBC", value: "Sm4Cbc", fips: false },
];

const UNAUTHENTICATED_SYM_MODES = new Set<SymMode>(["AesXts", "AesCbc", "AesCtr", "AesCfb", "AesOfb", "CamelliaCbc", "AriaCbc", "Sm4Cbc"]);

const RSA_MODES: readonly { label: string; value: RsaMode; fips: boolean }[] = [
    { label: "RSA-OAEP", value: "CkmRsaPkcsOaep", fips: true },
    { label: "RSA-AES Key Wrap", value: "CkmRsaAesKeyWrap", fips: true },
    { label: "RSA-PKCS v1.5", value: "CkmRsaPkcs", fips: false },
];

const RSA_HASHES: readonly { label: string; value: RsaHash; fips: boolean }[] = [
    { label: "SHA-256", value: "Sha256", fips: true },
    { label: "SHA-384", value: "Sha384", fips: true },
    { label: "SHA-512", value: "Sha512", fips: true },
    { label: "SHA-224", value: "Sha224", fips: true },
    { label: "SHA-1", value: "Sha1", fips: false },
];

function bytesToBase64(bytes: Uint8Array): string {
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
        binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
    }
    return window.btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array {
    const clean = b64.replace(/\s+/g, "");
    const binary = window.atob(clean);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        out[i] = binary.charCodeAt(i);
    }
    return out;
}

function bytesToHex(bytes: Uint8Array): string {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function toUint8Array(val: unknown): Uint8Array {
    if (val instanceof Uint8Array) return val;
    if (Array.isArray(val)) return new Uint8Array(val as number[]);
    return new Uint8Array();
}

function decodeStrictUtf8(bytes: Uint8Array): string | null {
    try {
        return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
        return null;
    }
}

interface ExecutionSnapshot {
    keyId: string;
    family: CryptoFamily | undefined;
    verb: CryptoVerb;
    effectiveInputMode: "text" | "file";
    payload: string;
    fileBytes: Uint8Array | null;
    fileRevision: number;
    sigInputMode: "text" | "file";
    signatureText: string;
    sigFileBytes: Uint8Array | null;
    sigFileRevision: number;
    symAlgo: SymMode;
    symNonce: string;
    symAad: string;
    rsaAlgo: RsaMode;
    rsaHash: RsaHash;
    digested: boolean;
    fpeDataType: FpeDataType;
    fpeAlphabet: string;
    fpeTweak: string;
    macSubMode: "compute" | "verify";
    macType: MacType;
    macHash: string;
    macDataEncoding: "utf8" | "hex";
    macTagHex: string;
    hashAlgo: string;
}

function snapshotsMatch(a: ExecutionSnapshot, b: ExecutionSnapshot, opts?: { allowInitialFamilyResolution?: boolean }): boolean {
    const keyMatches = a.verb === "hash" && b.verb === "hash" ? true : a.keyId === b.keyId;
    const familyMatches =
        opts?.allowInitialFamilyResolution && (a.family === undefined || b.family === undefined) ? true : a.family === b.family;
    return (
        keyMatches &&
        familyMatches &&
        a.verb === b.verb &&
        a.effectiveInputMode === b.effectiveInputMode &&
        (a.effectiveInputMode === "file" ? a.fileBytes === b.fileBytes && a.fileRevision === b.fileRevision : a.payload === b.payload) &&
        a.sigInputMode === b.sigInputMode &&
        (a.verb !== "verify" ||
            (a.sigInputMode === "file"
                ? a.sigFileBytes === b.sigFileBytes && a.sigFileRevision === b.sigFileRevision
                : a.signatureText === b.signatureText)) &&
        a.symAlgo === b.symAlgo &&
        a.symNonce === b.symNonce &&
        a.symAad === b.symAad &&
        a.rsaAlgo === b.rsaAlgo &&
        a.rsaHash === b.rsaHash &&
        a.digested === b.digested &&
        a.fpeDataType === b.fpeDataType &&
        a.fpeAlphabet === b.fpeAlphabet &&
        a.fpeTweak === b.fpeTweak &&
        a.macSubMode === b.macSubMode &&
        a.macType === b.macType &&
        a.macHash === b.macHash &&
        a.macDataEncoding === b.macDataEncoding &&
        (a.verb !== "mac" || a.macSubMode !== "verify" || a.macTagHex === b.macTagHex) &&
        a.hashAlgo === b.hashAlgo
    );
}

const CryptoActionPanel: React.FC<CryptoActionPanelProps> = ({
    object,
    keyId,
    verb: controlledVerb,
    initialMacSubMode,
    onEffectiveMacSubModeChange,
    onVerbChange,
    onEnsureObject,
    onRoundTrip,
    handoff,
    compact = false,
    hideVerbSelector = false,
}) => {
    const { t } = useTranslation(["actions", "common"]);
    const { serverUrl } = useAuth();
    const isFips = useOutletContext<LayoutOutletContext | undefined>()?.isFips ?? true;
    const { macTypes, hashingAlgorithms: macHashingAlgorithms } = useMacOptions();
    const [messageApi, messageContextHolder] = message.useMessage();

    const currentKeyId = (keyId ?? object?.uid ?? "").trim();
    const caps = useMemo(() => (object ? getKeyCapabilities(object, isFips) : null), [isFips, object]);
    const availableVerbs: CryptoVerb[] = useMemo(() => {
        if (!object) return controlledVerb ? [controlledVerb] : ["hash"];
        return caps && caps.verbs.length > 0 ? caps.verbs : [];
    }, [caps, controlledVerb, object]);

    const [internalVerb, setInternalVerb] = useState<CryptoVerb>(controlledVerb ?? availableVerbs[0] ?? "encrypt");
    const activeVerb = controlledVerb ?? internalVerb;

    const [inputMode, setInputMode] = useState<"text" | "file">("text");
    const [payload, setPayload] = useState<string>("");
    const [fileName, setFileName] = useState<string | null>(null);
    const [fileBytes, setFileBytes] = useState<Uint8Array | null>(null);
    const [fileRevision, setFileRevision] = useState<number>(0);

    const [sigInputMode, setSigInputMode] = useState<"text" | "file">("text");
    const [signatureText, setSignatureText] = useState<string>("");
    const [sigFileName, setSigFileName] = useState<string | null>(null);
    const [sigFileBytes, setSigFileBytes] = useState<Uint8Array | null>(null);
    const [sigFileRevision, setSigFileRevision] = useState<number>(0);

    const [symAlgo, setSymAlgo] = useState<SymMode>("AesGcm");
    const [symNonce, setSymNonce] = useState<string>("");
    const [symAad, setSymAad] = useState<string>("");
    const [rsaAlgo, setRsaAlgo] = useState<RsaMode>("CkmRsaPkcsOaep");
    const [rsaHash, setRsaHash] = useState<RsaHash>("Sha256");
    const [digested, setDigested] = useState<boolean>(false);

    const [fpeDataType, setFpeDataType] = useState<FpeDataType>("text");
    const [fpeAlphabet, setFpeAlphabet] = useState<string>("alpha_numeric");
    const [fpeTweak, setFpeTweak] = useState<string>("");

    const [macSubMode, setMacSubMode] = useState<"compute" | "verify">(initialMacSubMode ?? "compute");
    const [prevInitMacSubMode, setPrevInitMacSubMode] = useState(initialMacSubMode);
    if (initialMacSubMode && initialMacSubMode !== prevInitMacSubMode) {
        setPrevInitMacSubMode(initialMacSubMode);
        setMacSubMode(initialMacSubMode);
    }
    const [macType, setMacType] = useState<MacType>("HMAC");
    const [macHash, setMacHash] = useState<string>("SHA256");
    const [macDataEncoding, setMacDataEncoding] = useState<"utf8" | "hex">("utf8");
    const [macTagHex, setMacTagHex] = useState<string>("");

    const [hashAlgo, setHashAlgo] = useState<string>("SHA256");
    const [hashAlgorithms, setHashAlgorithms] = useState<{ value: string; label: string }[]>([]);

    const [running, setRunning] = useState<boolean>(false);
    const [errorMsg, setErrorMsg] = useState<string | null>(null);
    const [outputText, setOutputText] = useState<string | null>(null);
    const [outputBytes, setOutputBytes] = useState<Uint8Array | null>(null);
    const [outputIsBinary, setOutputIsBinary] = useState<boolean>(false);
    const [outputDownloadName, setOutputDownloadName] = useState<string>("output.bin");
    const [sharedSecretBytes, setSharedSecretBytes] = useState<Uint8Array | null>(null);
    const [revealSecret, setRevealSecret] = useState<boolean>(false);
    const [verifyResult, setVerifyResult] = useState<{ valid: boolean; label: string } | null>(null);
    const [resultSnapshot, setResultSnapshot] = useState<ExecutionSnapshot | null>(null);

    const isFpeFlow = caps?.family === "fpe" && (activeVerb === "encrypt" || activeVerb === "decrypt");
    const showInputSection = activeVerb !== "encapsulate";
    const showInputModeToggle = showInputSection && !isFpeFlow;
    const effectiveInputMode = showInputModeToggle ? inputMode : "text";

    useEffect(() => {
        try {
            const opts = wasm.get_hash_algorithms() as { value: string; label: string }[];
            if (Array.isArray(opts) && opts.length > 0) setHashAlgorithms(opts);
        } catch {
            /* WASM not loaded yet */
        }
    }, []);

    const symAlgoOptions = useMemo(() => {
        const algoLower = object?.algorithm.toLowerCase() ?? "";
        if (algoLower.includes("chacha")) {
            return SYM_MODES.filter((o) => o.value === "Chacha20Poly1305" && (!isFips || o.fips));
        }
        return SYM_MODES.filter((o) => (!isFips || o.fips) && o.value !== "Chacha20Poly1305");
    }, [isFips, object?.algorithm]);

    const rsaAlgoOptions = useMemo(() => RSA_MODES.filter((o) => !isFips || o.fips), [isFips]);
    const rsaHashOptions = useMemo(() => RSA_HASHES.filter((o) => !isFips || o.fips), [isFips]);

    const effectiveSymAlgo: SymMode = useMemo(
        () => (symAlgoOptions.some((o) => o.value === symAlgo) ? symAlgo : (symAlgoOptions[0]?.value ?? symAlgo)),
        [symAlgo, symAlgoOptions],
    );
    const effectiveRsaAlgo: RsaMode = useMemo(
        () => (rsaAlgoOptions.some((o) => o.value === rsaAlgo) ? rsaAlgo : (rsaAlgoOptions[0]?.value ?? rsaAlgo)),
        [rsaAlgo, rsaAlgoOptions],
    );

    useEffect(() => {
        if (fpeDataType === "text") {
            setFpeAlphabet("alpha_numeric");
        } else if (fpeDataType === "integer") {
            setFpeAlphabet("numeric");
        }
    }, [fpeDataType]);

    useEffect(() => {
        if (controlledVerb) {
            setInternalVerb(controlledVerb);
        } else if (availableVerbs.length > 0 && !availableVerbs.includes(internalVerb)) {
            setInternalVerb(availableVerbs[0]);
        }
    }, [availableVerbs, controlledVerb, internalVerb]);

    const effectiveMacSubMode: "compute" | "verify" = caps?.macVerifyOnly ? "verify" : macSubMode;

    useEffect(() => {
        onEffectiveMacSubModeChange?.(effectiveMacSubMode);
    }, [effectiveMacSubMode, onEffectiveMacSubModeChange]);

    const currentSnapshot: ExecutionSnapshot = useMemo(
        () => ({
            keyId: activeVerb === "hash" ? "" : currentKeyId,
            family: caps?.family,
            verb: activeVerb,
            effectiveInputMode,
            payload,
            fileBytes,
            fileRevision,
            sigInputMode,
            signatureText,
            sigFileBytes,
            sigFileRevision,
            symAlgo: effectiveSymAlgo,
            symNonce,
            symAad,
            rsaAlgo: effectiveRsaAlgo,
            rsaHash,
            digested,
            fpeDataType,
            fpeAlphabet,
            fpeTweak,
            macSubMode: effectiveMacSubMode,
            macType,
            macHash: macType === "HMAC" ? macHash : "",
            macDataEncoding: effectiveInputMode === "text" ? macDataEncoding : "utf8",
            macTagHex,
            hashAlgo,
        }),
        [
            activeVerb,
            caps?.family,
            currentKeyId,
            digested,
            effectiveInputMode,
            effectiveMacSubMode,
            effectiveRsaAlgo,
            effectiveSymAlgo,
            fileBytes,
            fileRevision,
            fpeAlphabet,
            fpeDataType,
            fpeTweak,
            hashAlgo,
            macDataEncoding,
            macHash,
            macTagHex,
            macType,
            payload,
            rsaHash,
            sigFileBytes,
            sigFileRevision,
            sigInputMode,
            signatureText,
            symAad,
            symNonce,
        ],
    );

    const runIdRef = useRef<number>(0);
    const fileLoadIdRef = useRef<number>(0);
    const sigFileLoadIdRef = useRef<number>(0);
    const latestSnapshotRef = useRef<ExecutionSnapshot>(currentSnapshot);

    useLayoutEffect(() => {
        const prev = latestSnapshotRef.current;
        const changed = !snapshotsMatch(prev, currentSnapshot, { allowInitialFamilyResolution: true });
        latestSnapshotRef.current = currentSnapshot;
        if (changed) {
            runIdRef.current += 1;
            setRunning(false);
        }
    }, [currentSnapshot]);

    const [appliedHandoffId, setAppliedHandoffId] = useState<number>(0);

    // Clear previous outputs immediately during render as soon as ANY input, file, option, key, or verb
    // no longer matches the snapshot that produced the result.
    const contextMatchesResult = resultSnapshot !== null && snapshotsMatch(resultSnapshot, currentSnapshot);

    if (resultSnapshot !== null && !contextMatchesResult) {
        setResultSnapshot(null);
        setRunning(false);
        setErrorMsg(null);
        setOutputText(null);
        setOutputBytes(null);
        setOutputIsBinary(false);
        setSharedSecretBytes(null);
        setRevealSecret(false);
        setVerifyResult(null);
    }

    const clearOutputs = () => {
        setOutputText(null);
        setOutputBytes(null);
        setOutputIsBinary(false);
        setSharedSecretBytes(null);
        setRevealSecret(false);
        setVerifyResult(null);
    };

    if (handoff && handoff.id !== appliedHandoffId) {
        setAppliedHandoffId(handoff.id);
        if (handoff.fileBytes && handoff.fileName) {
            fileLoadIdRef.current += 1;
            setInputMode("file");
            setFileBytes(handoff.fileBytes);
            setFileName(handoff.fileName);
            setFileRevision((n) => n + 1);
            setPayload("");
        } else if (handoff.textPayload !== undefined) {
            fileLoadIdRef.current += 1;
            setInputMode("text");
            setPayload(handoff.textPayload);
            setFileBytes(null);
            setFileName(null);
        }
        if (handoff.signatureText !== undefined) {
            sigFileLoadIdRef.current += 1;
            setSigInputMode("text");
            setSignatureText(handoff.signatureText);
            setSigFileBytes(null);
            setSigFileName(null);
        }
        if (handoff.macTagHex !== undefined) {
            setMacTagHex(handoff.macTagHex);
        }
        if (handoff.macSubMode) {
            setMacSubMode(handoff.macSubMode);
        }
    }

    const copyText = async (value: string) => {
        try {
            await navigator.clipboard.writeText(value);
            void messageApi.success(t("common:copiedToClipboard"));
        } catch {
            void messageApi.error(t("cryptoStudio.clipboardError"));
        }
    };

    const handleClear = () => {
        runIdRef.current += 1;
        fileLoadIdRef.current += 1;
        sigFileLoadIdRef.current += 1;
        setRunning(false);
        setPayload("");
        setFileName(null);
        setFileBytes(null);
        setFileRevision((n) => n + 1);
        setSignatureText("");
        setSigFileName(null);
        setSigFileBytes(null);
        setSigFileRevision((n) => n + 1);
        setMacTagHex("");
        setErrorMsg(null);
        clearOutputs();
        setResultSnapshot(null);
    };

    const readInputBytes = (opts: {
        expectBase64Text?: boolean;
        expectHexText?: boolean;
        uid?: string;
    }): {
        bytes: Uint8Array;
        baseName: string;
    } => {
        if (effectiveInputMode === "file") {
            if (!fileBytes || !fileName) {
                throw new Error(t("cryptoStudio.selectFileFirst"));
            }
            return { bytes: fileBytes, baseName: fileName };
        }
        if (!payload.trim()) {
            throw new Error(t("cryptoStudio.enterDataFirst"));
        }
        if (opts.expectHexText) {
            const clean = payload.trim().replace(/\s+/g, "");
            if (!HEX_BYTES_PATTERN.test(clean)) {
                throw new Error(t("macCompute.dataHexError"));
            }
            return { bytes: hexToBytes(clean), baseName: `${opts.uid ?? "data"}.bin` };
        }
        if (opts.expectBase64Text) {
            try {
                return { bytes: base64ToBytes(payload), baseName: `${opts.uid ?? "data"}.enc` };
            } catch {
                throw new Error(t("cryptoStudio.invalidBase64Input"));
            }
        }
        return { bytes: new TextEncoder().encode(payload), baseName: `${opts.uid ?? "message"}.txt` };
    };

    const handleRun = async () => {
        const thisRunId = ++runIdRef.current;
        const startedSnapshot = currentSnapshot;
        const startedVerb = startedSnapshot.verb;
        const startedMacSubMode = startedSnapshot.macSubMode;
        let resolvedFamily: CryptoFamily | undefined = startedSnapshot.family;
        const isStale = (expectedKeyId = startedSnapshot.keyId) => {
            if (thisRunId !== runIdRef.current) return true;
            const expected: ExecutionSnapshot = {
                ...startedSnapshot,
                keyId: startedVerb === "hash" ? "" : expectedKeyId,
                family: resolvedFamily ?? latestSnapshotRef.current.family,
            };
            return !snapshotsMatch(expected, latestSnapshotRef.current, { allowInitialFamilyResolution: true });
        };
        const markResult = (resolvedKeyId: string) => {
            setResultSnapshot({
                ...startedSnapshot,
                keyId: startedVerb === "hash" ? "" : resolvedKeyId,
                family: resolvedFamily ?? latestSnapshotRef.current.family,
            });
        };

        setErrorMsg(null);
        setOutputText(null);
        setOutputBytes(null);
        setOutputIsBinary(false);
        setSharedSecretBytes(null);
        setRevealSecret(false);
        setVerifyResult(null);
        setResultSnapshot(null);
        setRunning(true);

        let targetKeyId = startedSnapshot.keyId;

        try {
            // 1. Keyless Hash
            if (startedVerb === "hash") {
                const { bytes } = readInputBytes({});
                const req = wasm.hash_ttlv_request(bytes, hashAlgo);
                const respStr = await sendKmipRequest(req, serverUrl);
                if (isStale("")) return;
                if (!respStr) throw new Error(t("cryptoStudio.emptyServerResponse"));
                const resp = wasm.parse_hash_ttlv_response(respStr) as Record<string, unknown>;
                if (isStale("")) return;
                const hashBytes = toUint8Array(resp.data ?? resp.Data);
                markResult("");
                setOutputBytes(hashBytes);
                setOutputDownloadName(`digest-${hashAlgo.toLowerCase()}.txt`);
                setOutputText(bytesToHex(hashBytes));
                return;
            }

            const resolvedObj = object ?? (await onEnsureObject?.());
            if (!resolvedObj) {
                throw new Error(t("cryptoStudio.missingKeyId"));
            }
            targetKeyId = resolvedObj.uid;
            const resolvedCaps = getKeyCapabilities(resolvedObj, isFips);
            resolvedFamily = resolvedCaps.family;
            if (isStale(targetKeyId)) return;

            if (resolvedCaps.disabledReason) {
                throw new Error(t(resolvedCaps.disabledReason.key, resolvedCaps.disabledReason.values));
            }
            const stateNorm = resolvedObj.state.toLowerCase().replace(/[\s_-]/g, "");
            const isNonActiveKey = stateNorm === "deactivated" || stateNorm === "compromised";
            if (
                !resolvedCaps.verbs.includes(startedVerb) ||
                (resolvedCaps.macVerifyOnly && startedVerb === "mac" && startedMacSubMode === "compute")
            ) {
                if (
                    isNonActiveKey &&
                    (startedVerb === "encrypt" || startedVerb === "encapsulate" || startedVerb === "sign" || startedVerb === "mac")
                ) {
                    throw new Error(
                        t("cryptoStudio.verbRequiresActive", {
                            verb: t(`cryptoStudio.verb.${startedVerb}`),
                            state: resolvedObj.state,
                        }),
                    );
                }
                throw new Error(
                    t("cryptoStudio.incompatibleVerb", {
                        verb: t(`cryptoStudio.verb.${startedVerb}`),
                        objectType: resolvedObj.objectType,
                        algorithm: resolvedObj.algorithm,
                    }),
                );
            }

            const uid = resolvedObj.uid;
            const family = resolvedCaps.family;

            const decodeOptionalHexAad = (): Uint8Array | undefined => {
                if (UNAUTHENTICATED_SYM_MODES.has(effectiveSymAlgo) || !symAad.trim()) return undefined;
                const cleanAad = symAad.trim().replace(/\s+/g, "");
                if (!HEX_BYTES_PATTERN.test(cleanAad)) {
                    throw new Error(t("cryptoStudio.invalidHexAad"));
                }
                return hexToBytes(cleanAad);
            };

            // 2. Symmetric Encrypt / Decrypt
            if (family === "sym" && startedVerb === "encrypt") {
                const { bytes, baseName } = readInputBytes({ uid });
                const unauth = UNAUTHENTICATED_SYM_MODES.has(effectiveSymAlgo);
                const callerChoosesNonce = !(isFips && effectiveSymAlgo === "AesGcm") && !unauth;
                let nonceBytes: Uint8Array | undefined;
                if (callerChoosesNonce && symNonce.trim()) {
                    const cleanNonce = symNonce.trim();
                    if (!HEX_BYTES_PATTERN.test(cleanNonce)) {
                        throw new Error(t("symmetricEncrypt.enterNonce"));
                    }
                    nonceBytes = hexToBytes(cleanNonce);
                }
                const aadBytes = decodeOptionalHexAad();

                const req = wasm.encrypt_sym_ttlv_request(uid, undefined, bytes, nonceBytes, aadBytes, effectiveSymAlgo);
                const respStr = await sendKmipRequest(req, serverUrl);
                if (isStale(uid)) return;
                if (!respStr) throw new Error(t("cryptoStudio.emptyServerResponse"));
                const resp = await wasm.parse_encrypt_ttlv_response(respStr);
                if (isStale(uid)) return;

                // Server omits IVCounterNonce when caller supplied it (KMIP 2.1 Table 215).
                const iv = toUint8Array(resp.IVCounterNonce ?? nonceBytes);
                const ct = toUint8Array(resp.Data);
                const tag = toUint8Array(resp.AuthenticatedEncryptionTag);
                const combined = new Uint8Array(iv.length + ct.length + tag.length);
                combined.set(iv, 0);
                combined.set(ct, iv.length);
                combined.set(tag, iv.length + ct.length);

                markResult(uid);
                setOutputBytes(combined);
                setOutputDownloadName(`${baseName}.enc`);
                setOutputText(bytesToBase64(combined));
                return;
            }

            if (family === "sym" && startedVerb === "decrypt") {
                const { bytes, baseName } = readInputBytes({ expectBase64Text: true, uid });
                const aadBytes = decodeOptionalHexAad();

                const req = wasm.decrypt_sym_ttlv_request(uid, bytes, aadBytes, effectiveSymAlgo);
                const respStr = await sendKmipRequest(req, serverUrl);
                if (isStale(uid)) return;
                if (!respStr) throw new Error(t("cryptoStudio.emptyServerResponse"));
                const resp = await wasm.parse_decrypt_ttlv_response(respStr);
                if (isStale(uid)) return;

                const plain = toUint8Array(resp.Data);
                markResult(uid);
                setOutputBytes(plain);
                setOutputDownloadName(baseName.endsWith(".enc") ? baseName.slice(0, -4) : `${baseName}.plain`);
                const decoded = decodeStrictUtf8(plain);
                if (decoded !== null) {
                    setOutputText(decoded);
                } else {
                    setOutputIsBinary(true);
                }
                return;
            }

            // 3. RSA / Certificate Encrypt & RSA Decrypt
            if ((family === "rsa" || family === "certificates") && startedVerb === "encrypt") {
                const { bytes, baseName } = readInputBytes({ uid });
                const req =
                    family === "certificates"
                        ? wasm.encrypt_certificate_ttlv_request(uid, bytes, undefined, effectiveRsaAlgo)
                        : wasm.encrypt_rsa_ttlv_request(uid, bytes, effectiveRsaAlgo, rsaHash);
                const respStr = await sendKmipRequest(req, serverUrl);
                if (isStale(uid)) return;
                if (!respStr) throw new Error(t("cryptoStudio.emptyServerResponse"));
                const resp = await wasm.parse_encrypt_ttlv_response(respStr);
                if (isStale(uid)) return;

                const ct = toUint8Array(resp.Data);
                markResult(uid);
                setOutputBytes(ct);
                setOutputDownloadName(`${baseName}.enc`);
                setOutputText(bytesToBase64(ct));
                return;
            }

            if (family === "rsa" && startedVerb === "decrypt") {
                const { bytes, baseName } = readInputBytes({ expectBase64Text: true, uid });
                const req = wasm.decrypt_rsa_ttlv_request(uid, bytes, effectiveRsaAlgo, rsaHash);
                const respStr = await sendKmipRequest(req, serverUrl);
                if (isStale(uid)) return;
                if (!respStr) throw new Error(t("cryptoStudio.emptyServerResponse"));
                const resp = await wasm.parse_decrypt_ttlv_response(respStr);
                if (isStale(uid)) return;

                const plain = toUint8Array(resp.Data);
                markResult(uid);
                setOutputBytes(plain);
                setOutputDownloadName(baseName.endsWith(".enc") ? baseName.slice(0, -4) : `${baseName}.plain`);
                const decoded = decodeStrictUtf8(plain);
                if (decoded !== null) {
                    setOutputText(decoded);
                } else {
                    setOutputIsBinary(true);
                }
                return;
            }

            // 4. EC Encrypt / Decrypt
            if (family === "ec" && startedVerb === "encrypt") {
                const { bytes, baseName } = readInputBytes({ uid });
                const req = wasm.encrypt_ec_ttlv_request(uid, bytes);
                const respStr = await sendKmipRequest(req, serverUrl);
                if (isStale(uid)) return;
                if (!respStr) throw new Error(t("cryptoStudio.emptyServerResponse"));
                const resp = await wasm.parse_encrypt_ttlv_response(respStr);
                if (isStale(uid)) return;

                const ct = toUint8Array(resp.Data);
                markResult(uid);
                setOutputBytes(ct);
                setOutputDownloadName(`${baseName}.enc`);
                setOutputText(bytesToBase64(ct));
                return;
            }

            if (family === "ec" && startedVerb === "decrypt") {
                const { bytes, baseName } = readInputBytes({ expectBase64Text: true, uid });
                const req = wasm.decrypt_ec_ttlv_request(uid, bytes);
                const respStr = await sendKmipRequest(req, serverUrl);
                if (isStale(uid)) return;
                if (!respStr) throw new Error(t("cryptoStudio.emptyServerResponse"));
                const resp = await wasm.parse_decrypt_ttlv_response(respStr);
                if (isStale(uid)) return;

                const plain = toUint8Array(resp.Data);
                markResult(uid);
                setOutputBytes(plain);
                setOutputDownloadName(baseName.endsWith(".enc") ? baseName.slice(0, -4) : `${baseName}.plain`);
                const decoded = decodeStrictUtf8(plain);
                if (decoded !== null) {
                    setOutputText(decoded);
                } else {
                    setOutputIsBinary(true);
                }
                return;
            }

            // 5. OpenPGP Encrypt / Decrypt (non-FIPS)
            if (family === "pgp" && startedVerb === "encrypt") {
                const { bytes, baseName } = readInputBytes({ uid });
                const req = wasm.encrypt_pgp_ttlv_request(uid, bytes);
                const respStr = await sendKmipRequest(req, serverUrl);
                if (isStale(uid)) return;
                if (!respStr) throw new Error(t("cryptoStudio.emptyServerResponse"));
                const resp = await wasm.parse_encrypt_ttlv_response(respStr);
                if (isStale(uid)) return;

                const ct = toUint8Array(resp.Data);
                markResult(uid);
                setOutputBytes(ct);
                setOutputDownloadName(`${baseName}.gpg`);
                setOutputText(bytesToBase64(ct));
                return;
            }

            if (family === "pgp" && startedVerb === "decrypt") {
                const { bytes, baseName } = readInputBytes({ expectBase64Text: true, uid });
                const req = wasm.decrypt_pgp_ttlv_request(uid, bytes);
                const respStr = await sendKmipRequest(req, serverUrl);
                if (isStale(uid)) return;
                if (!respStr) throw new Error(t("cryptoStudio.emptyServerResponse"));
                const resp = await wasm.parse_decrypt_ttlv_response(respStr);
                if (isStale(uid)) return;

                const plain = toUint8Array(resp.Data);
                markResult(uid);
                setOutputBytes(plain);
                setOutputDownloadName(baseName.endsWith(".gpg") ? baseName.slice(0, -4) : `${baseName}.plain`);
                const decoded = decodeStrictUtf8(plain);
                if (decoded !== null) {
                    setOutputText(decoded);
                } else {
                    setOutputIsBinary(true);
                }
                return;
            }

            // 6. FPE-FF1 Encrypt / Decrypt (non-FIPS)
            if (family === "fpe" && (startedVerb === "encrypt" || startedVerb === "decrypt")) {
                if (!payload.trim()) throw new Error(t("cryptoStudio.enterDataFirst"));
                const prefix = startedVerb === "encrypt" ? "fpeEncrypt" : "fpeDecrypt";
                const tweak = fpeTweak.trim()
                    ? parseFpeTweakHex(fpeTweak.trim(), {
                          evenHexError: t(`${prefix}.tweakEvenHexError`),
                          hexCharsError: t(`${prefix}.tweakHexCharsError`),
                      })
                    : undefined;
                const inputBytes = new TextEncoder().encode(payload);
                const authData = buildFpeAuthenticatedData(fpeDataType, fpeAlphabet);
                const req =
                    startedVerb === "encrypt"
                        ? wasm.encrypt_fpe_ttlv_request(uid, inputBytes, tweak, authData)
                        : wasm.decrypt_fpe_ttlv_request(uid, inputBytes, tweak, authData);
                const respStr = await sendKmipRequest(req, serverUrl);
                if (isStale(uid)) return;
                if (!respStr) throw new Error(t("cryptoStudio.emptyServerResponse"));
                const resp =
                    startedVerb === "encrypt"
                        ? await wasm.parse_encrypt_ttlv_response(respStr)
                        : await wasm.parse_decrypt_ttlv_response(respStr);
                if (isStale(uid)) return;

                const outBytes = toUint8Array((resp as { Data?: unknown }).Data);
                markResult(uid);
                setOutputBytes(outBytes);
                setOutputDownloadName(`${uid}-${startedVerb}.txt`);
                setOutputText(new TextDecoder().decode(outBytes));
                return;
            }

            // 7. PQC Hybrid KEM-DEM Encrypt / Decrypt
            if (family === "pqc" && startedVerb === "encrypt") {
                const { bytes, baseName } = readInputBytes({ uid });
                const req = wasm.encrypt_ec_ttlv_request(uid, new Uint8Array());
                const respStr = await sendKmipRequest(req, serverUrl);
                if (isStale(uid)) return;
                if (!respStr) throw new Error(t("cryptoStudio.emptyServerResponse"));
                const resp = (await wasm.parse_encrypt_ttlv_response(respStr)) as Record<string, unknown>;
                if (isStale(uid)) return;
                const rawData = resp.Data as Uint8Array | number[] | undefined;
                if (!rawData) throw new Error(t("pqcEncrypt.invalidResponse"));

                let encrypted: Uint8Array;
                const kem = unpackKemEncapsulation(rawData);
                try {
                    encrypted = await kemDemEncrypt(kem, bytes);
                } finally {
                    kem.sharedSecret.fill(0);
                    rawData.fill(0);
                }
                if (isStale(uid)) return;
                markResult(uid);
                setOutputBytes(encrypted);
                setOutputDownloadName(`${baseName}.enc`);
                setOutputText(bytesToBase64(encrypted));
                return;
            }

            if (family === "pqc" && startedVerb === "decrypt") {
                const { bytes, baseName } = readInputBytes({ expectBase64Text: true, uid });
                let parsed;
                try {
                    parsed = parseKemDem(bytes);
                } catch {
                    throw new Error(t("pqcDecrypt.invalidFile"));
                }
                const req = wasm.decrypt_ec_ttlv_request(uid, parsed.encapsulation);
                const respStr = await sendKmipRequest(req, serverUrl);
                if (isStale(uid)) return;
                if (!respStr) throw new Error(t("cryptoStudio.emptyServerResponse"));
                const resp = (await wasm.parse_decrypt_ttlv_response(respStr)) as Record<string, unknown>;
                if (isStale(uid)) return;
                const rawData = resp.Data as Uint8Array | number[] | undefined;
                if (!rawData) throw new Error(t("pqcDecrypt.emptyData"));

                const secret = rawData instanceof Uint8Array ? rawData : new Uint8Array(rawData);
                let plain: Uint8Array;
                try {
                    plain = await kemDemDecrypt(parsed, secret);
                } catch {
                    throw new Error(t("pqcDecrypt.decryptFailed"));
                } finally {
                    secret.fill(0);
                    rawData.fill(0);
                }
                if (isStale(uid)) return;
                markResult(uid);
                setOutputBytes(plain);
                setOutputDownloadName(baseName.endsWith(".enc") ? baseName.slice(0, -4) : `${baseName}.plain`);
                const decoded = decodeStrictUtf8(plain);
                if (decoded !== null) {
                    setOutputText(decoded);
                } else {
                    setOutputIsBinary(true);
                }
                return;
            }

            // 8. PQC Raw KEM Encapsulate / Decapsulate (distinct from Encrypt / Decrypt)
            if (family === "pqc" && startedVerb === "encapsulate") {
                const req = wasm.encrypt_ec_ttlv_request(uid, new Uint8Array());
                const respStr = await sendKmipRequest(req, serverUrl);
                if (isStale(uid)) return;
                if (!respStr) throw new Error(t("cryptoStudio.emptyServerResponse"));
                const resp = (await wasm.parse_encrypt_ttlv_response(respStr)) as Record<string, unknown>;
                if (isStale(uid)) return;
                const data = resp.Data as Uint8Array | number[] | undefined;
                if (!data) throw new Error(t("pqcEncapsulate.invalidResponse"));
                const unpacked = unpackKemEncapsulation(data);

                markResult(uid);
                setOutputBytes(unpacked.encapsulation);
                setOutputDownloadName("encapsulation.bin");
                setOutputText(bytesToBase64(unpacked.encapsulation));
                setSharedSecretBytes(unpacked.sharedSecret);
                return;
            }

            if (family === "pqc" && startedVerb === "decapsulate") {
                const { bytes } = readInputBytes({ expectBase64Text: true, uid });
                const req = wasm.decrypt_ec_ttlv_request(uid, bytes);
                const respStr = await sendKmipRequest(req, serverUrl);
                if (isStale(uid)) return;
                if (!respStr) throw new Error(t("cryptoStudio.emptyServerResponse"));
                const resp = (await wasm.parse_decrypt_ttlv_response(respStr)) as Record<string, unknown>;
                if (isStale(uid)) return;
                const ssBytes = toUint8Array(resp.Data);
                if (ssBytes.length === 0) throw new Error(t("pqcDecapsulate.emptyData"));
                markResult(uid);
                setSharedSecretBytes(ssBytes);
                return;
            }

            // 9. Sign / Verify (RSA, EC, PQC, OpenPGP)
            if (startedVerb === "sign") {
                const { bytes, baseName } = readInputBytes({ uid });
                const allowDigested = family === "rsa" || family === "ec";
                const req = await wasm.sign_ttlv_request(uid, bytes, undefined, allowDigested ? digested : false);
                const respStr = await sendKmipRequest(req, serverUrl);
                if (isStale(uid)) return;
                if (!respStr) throw new Error(t("cryptoStudio.emptyServerResponse"));
                const resp = await wasm.parse_sign_ttlv_response(respStr);
                if (isStale(uid)) return;

                const sig = extractSignatureBytes(resp);
                markResult(uid);
                setOutputBytes(sig);
                setOutputDownloadName(`${baseName}.sig`);
                setOutputText(bytesToBase64(sig));
                return;
            }

            if (startedVerb === "verify") {
                const { bytes: dataBuf } = readInputBytes({ uid });
                let rawSig: Uint8Array | undefined;
                if (sigInputMode === "file") {
                    rawSig = sigFileBytes ?? undefined;
                } else if (signatureText.trim()) {
                    rawSig = new TextEncoder().encode(signatureText.trim());
                }
                const sigBuf = decodeUploadedSignature(rawSig);
                if (!sigBuf || sigBuf.byteLength === 0) {
                    throw new Error(t("cryptoStudio.enterSignatureFirst"));
                }
                const allowDigested = family === "rsa" || family === "ec";
                const req = await wasm.signature_verify_ttlv_request(uid, dataBuf, sigBuf, undefined, allowDigested ? digested : false);
                const respStr = await sendKmipRequest(req, serverUrl);
                if (isStale(uid)) return;
                if (!respStr) throw new Error(t("cryptoStudio.emptyServerResponse"));
                const resp = (await wasm.parse_signature_verify_ttlv_response(respStr)) as Record<string, unknown>;
                if (isStale(uid)) return;

                const rawValidity = resp.ValidityIndicator ?? resp.validity_indicator ?? resp.validityIndicator;
                const isValid = rawValidity === "Valid" || rawValidity === true;
                markResult(uid);
                setVerifyResult({
                    valid: isValid,
                    label: isValid ? t("cryptoStudio.signatureValid") : t("cryptoStudio.signatureInvalid"),
                });
                return;
            }

            // 10. MAC Compute / Verify (SymmetricKey)
            if (startedVerb === "mac") {
                const { bytes } = readInputBytes({ expectHexText: macDataEncoding === "hex", uid });
                const hashOpt = macType === "HMAC" ? macHash : undefined;

                if (startedMacSubMode === "compute") {
                    const req = wasm.mac_ttlv_request(uid, bytes, macType, hashOpt);
                    const respStr = await sendKmipRequest(req, serverUrl);
                    if (isStale(uid)) return;
                    if (!respStr) throw new Error(t("cryptoStudio.emptyServerResponse"));
                    const parsed = JSON.parse(respStr) as { value?: Array<{ tag: string; value: string }> };
                    const macHex = parsed.value?.find((item) => item.tag === "MACData")?.value ?? "";
                    if (!macHex) throw new Error(t("cryptoStudio.emptyServerResponse"));
                    markResult(uid);
                    setOutputBytes(hexToBytes(macHex));
                    setOutputDownloadName(`${uid}.mac`);
                    setOutputText(macHex);
                    return;
                }

                const cleanTag = macTagHex.trim().replace(/\s+/g, "");
                if (!cleanTag || !HEX_BYTES_PATTERN.test(cleanTag)) {
                    throw new Error(t("macVerify.macDataHexError"));
                }
                const req = wasm.mac_verify_ttlv_request(uid, bytes, hexToBytes(cleanTag), macType, hashOpt);
                const respStr = await sendKmipRequest(req, serverUrl);
                if (isStale(uid)) return;
                if (!respStr) throw new Error(t("cryptoStudio.emptyServerResponse"));
                const parsed = JSON.parse(respStr) as { value?: Array<{ tag: string; value: unknown }> };
                const validityVal = parsed.value?.find((item) => item.tag === "ValidityIndicator")?.value;
                const isValid = validityVal === "Valid" || validityVal === true;
                markResult(uid);
                setVerifyResult({
                    valid: isValid,
                    label: isValid ? t("macVerify.valid") : t("macVerify.invalid"),
                });
            }
        } catch (err) {
            if (isStale(targetKeyId)) return;
            markResult(targetKeyId);
            setErrorMsg(err instanceof Error ? err.message : String(err));
        } finally {
            if (thisRunId === runIdRef.current) {
                setRunning(false);
            }
        }
    };

    const roundTripAction = useMemo<{
        nextVerb: CryptoVerb;
        label: string;
        buildHandoff: () => Omit<StudioHandoff, "id">;
    } | null>(() => {
        if (!onRoundTrip || !contextMatchesResult) return null;
        if (activeVerb === "encrypt" && outputText) {
            return {
                nextVerb: "decrypt",
                label: t("cryptoStudio.roundTripDecrypt"),
                buildHandoff: () => ({ textPayload: outputText }),
            };
        }
        if (activeVerb === "encapsulate" && outputText) {
            return {
                nextVerb: "decapsulate",
                label: t("cryptoStudio.roundTripDecapsulate"),
                buildHandoff: () => ({ textPayload: outputText }),
            };
        }
        if (activeVerb === "sign" && outputText) {
            return {
                nextVerb: "verify",
                label: t("cryptoStudio.roundTripVerify"),
                buildHandoff: () =>
                    effectiveInputMode === "file" && fileBytes && fileName
                        ? { fileBytes, fileName, signatureText: outputText }
                        : { textPayload: payload, signatureText: outputText },
            };
        }
        if (activeVerb === "mac" && effectiveMacSubMode === "compute" && outputText) {
            return {
                nextVerb: "mac",
                label: t("cryptoStudio.roundTripMacVerify"),
                buildHandoff: () =>
                    effectiveInputMode === "file" && fileBytes && fileName
                        ? { fileBytes, fileName, macTagHex: outputText, macSubMode: "verify" }
                        : { textPayload: payload, macTagHex: outputText, macSubMode: "verify" },
            };
        }
        return null;
    }, [
        activeVerb,
        contextMatchesResult,
        effectiveInputMode,
        effectiveMacSubMode,
        fileBytes,
        fileName,
        onRoundTrip,
        outputText,
        payload,
        t,
    ]);

    const fpePrefix = activeVerb === "decrypt" ? "fpeDecrypt" : "fpeEncrypt";
    const symUnauthenticated = UNAUTHENTICATED_SYM_MODES.has(effectiveSymAlgo);
    const symCallerNonce = !(isFips && effectiveSymAlgo === "AesGcm") && !symUnauthenticated;
    const verbBlockedByInactiveState =
        Boolean(caps && !caps.disabledReason && object && activeVerb !== "hash" && !caps.verbs.includes(activeVerb)) &&
        ["deactivated", "compromised"].includes((object?.state ?? "").toLowerCase().replace(/[\s_-]/g, ""));

    return (
        <div className="space-y-4" data-testid="crypto-action-panel">
            {messageContextHolder}
            {!hideVerbSelector && availableVerbs.length > 1 && (
                <div>
                    <Segmented
                        data-testid="panel-verb-segmented"
                        className="max-w-full [&_.ant-segmented-group]:flex-wrap"
                        size={compact ? "small" : "middle"}
                        value={activeVerb}
                        onChange={(val) => {
                            const next = val as CryptoVerb;
                            setInternalVerb(next);
                            onVerbChange?.(next);
                        }}
                        options={availableVerbs.map((v) => ({
                            value: v,
                            label: <span data-testid={`panel-verb-${v}`}>{t(`cryptoStudio.verb.${v}`)}</span>,
                        }))}
                    />
                </div>
            )}

            {caps?.disabledReason && activeVerb !== "hash" && (
                <Alert
                    data-testid="studio-disabled-alert"
                    type="warning"
                    showIcon
                    message={t(caps.disabledReason.key, caps.disabledReason.values)}
                />
            )}

            {verbBlockedByInactiveState && object && (
                <Alert
                    data-testid="studio-disabled-alert"
                    type="warning"
                    showIcon
                    message={t("cryptoStudio.verbRequiresActive", {
                        verb: t(`cryptoStudio.verb.${activeVerb}`),
                        state: object.state,
                    })}
                />
            )}

            {/* Algorithm & mode parameters */}
            {caps?.family === "sym" && (activeVerb === "encrypt" || activeVerb === "decrypt") && (
                <div className={compact ? "grid grid-cols-1 gap-3" : "grid grid-cols-1 md:grid-cols-3 gap-4"}>
                    <div>
                        <label className="block text-sm font-medium mb-1">{t("symmetricEncrypt.dataEncryptionAlgorithm")}</label>
                        <Select
                            data-testid="studio-sym-algo"
                            className="w-full"
                            value={effectiveSymAlgo}
                            options={symAlgoOptions}
                            onChange={(v) => setSymAlgo(v)}
                        />
                    </div>
                    {activeVerb === "encrypt" && symCallerNonce && (
                        <div>
                            <label className="block text-sm font-medium mb-1">{t("symmetricEncrypt.nonceIv")}</label>
                            <Input
                                data-testid="studio-sym-nonce"
                                value={symNonce}
                                onChange={(e) => setSymNonce(e.target.value)}
                                placeholder={t("symmetricEncrypt.enterNonce")}
                            />
                        </div>
                    )}
                    {!symUnauthenticated && (
                        <div>
                            <label className="block text-sm font-medium mb-1">{t("symmetricEncrypt.authenticationData")}</label>
                            <Input
                                data-testid="studio-sym-aad"
                                value={symAad}
                                onChange={(e) => setSymAad(e.target.value)}
                                placeholder={t("symmetricEncrypt.enterAuthenticationData")}
                            />
                        </div>
                    )}
                </div>
            )}

            {(caps?.family === "rsa" || caps?.family === "certificates") && (activeVerb === "encrypt" || activeVerb === "decrypt") && (
                <div className={compact ? "grid grid-cols-1 gap-3" : "grid grid-cols-1 md:grid-cols-2 gap-4"}>
                    <div>
                        <label className="block text-sm font-medium mb-1">{t("common:algorithm")}</label>
                        <Select
                            data-testid="studio-rsa-algo"
                            className="w-full"
                            value={effectiveRsaAlgo}
                            options={rsaAlgoOptions}
                            onChange={(v) => setRsaAlgo(v)}
                        />
                    </div>
                    {caps.family === "rsa" && effectiveRsaAlgo !== "CkmRsaPkcs" && (
                        <div>
                            <label className="block text-sm font-medium mb-1">{t("cryptoStudio.hashingAlgorithm")}</label>
                            <Select
                                data-testid="studio-rsa-hash"
                                className="w-full"
                                value={rsaHash}
                                options={rsaHashOptions}
                                onChange={(v) => setRsaHash(v)}
                            />
                        </div>
                    )}
                </div>
            )}

            {isFpeFlow && (
                <div className={compact ? "grid grid-cols-1 gap-3" : "grid grid-cols-1 md:grid-cols-3 gap-4"}>
                    <div>
                        <label className="block text-sm font-medium mb-1">{t(`${fpePrefix}.dataType`)}</label>
                        <Select
                            data-testid="studio-fpe-datatype"
                            className="w-full"
                            value={fpeDataType}
                            onChange={(v) => setFpeDataType(v)}
                            options={[
                                { label: t(`${fpePrefix}.dataTypeText`), value: "text" },
                                { label: t(`${fpePrefix}.dataTypeInteger`), value: "integer" },
                                { label: t(`${fpePrefix}.dataTypeFloat`), value: "float" },
                            ]}
                        />
                    </div>
                    {fpeDataType === "text" && (
                        <div>
                            <label className="block text-sm font-medium mb-1">{t(`${fpePrefix}.alphabet`)}</label>
                            <Select
                                data-testid="studio-fpe-alphabet"
                                className="w-full"
                                value={fpeAlphabet}
                                onChange={setFpeAlphabet}
                                options={[
                                    { label: t(`${fpePrefix}.alphabetAlphaNumeric`), value: "alpha_numeric" },
                                    { label: t(`${fpePrefix}.alphabetNumeric`), value: "numeric" },
                                    { label: t(`${fpePrefix}.alphabetAlphaLower`), value: "alpha_lower" },
                                    { label: t(`${fpePrefix}.alphabetAlphaUpper`), value: "alpha_upper" },
                                    { label: t(`${fpePrefix}.alphabetAlpha`), value: "alpha" },
                                    { label: t(`${fpePrefix}.alphabetHexaDecimal`), value: "hexa_decimal" },
                                    { label: t(`${fpePrefix}.alphabetChinese`), value: "chinese" },
                                    { label: t(`${fpePrefix}.alphabetLatin1Sup`), value: "latin1sup" },
                                ]}
                            />
                        </div>
                    )}
                    {fpeDataType === "integer" && (
                        <div>
                            <label className="block text-sm font-medium mb-1">{t(`${fpePrefix}.radixAlphabet`)}</label>
                            <Select
                                data-testid="studio-fpe-alphabet"
                                className="w-full"
                                value={fpeAlphabet}
                                onChange={setFpeAlphabet}
                                options={[
                                    { label: t(`${fpePrefix}.alphabetNumericBase10`), value: "numeric" },
                                    { label: t(`${fpePrefix}.alphabetHexaDecimalBase16`), value: "hexa_decimal" },
                                ]}
                            />
                        </div>
                    )}
                    <div>
                        <label className="block text-sm font-medium mb-1">{t(`${fpePrefix}.tweak`)}</label>
                        <Input
                            data-testid="studio-fpe-tweak"
                            value={fpeTweak}
                            onChange={(e) => setFpeTweak(e.target.value)}
                            placeholder={t(`${fpePrefix}.tweakPlaceholder`)}
                        />
                    </div>
                </div>
            )}

            {(caps?.family === "rsa" || caps?.family === "ec") && (activeVerb === "sign" || activeVerb === "verify") && (
                <div className="flex items-center gap-3">
                    <Switch data-testid="studio-digested-switch" checked={digested} onChange={setDigested} size="small" />
                    <span className="text-sm">{t("rsaSign.inputIsDigested")}</span>
                </div>
            )}

            {activeVerb === "mac" && (
                <div className="space-y-4">
                    <div className="flex flex-wrap items-center gap-4">
                        <Segmented
                            data-testid="studio-mac-mode"
                            value={effectiveMacSubMode}
                            onChange={(v) => setMacSubMode(v as "compute" | "verify")}
                            options={[
                                {
                                    value: "compute",
                                    disabled: Boolean(caps?.macVerifyOnly),
                                    label: <span data-testid="studio-mac-compute">{t("common:compute")}</span>,
                                },
                                { value: "verify", label: <span data-testid="studio-mac-verify">{t("common:verify")}</span> },
                            ]}
                        />
                        {effectiveInputMode === "text" && (
                            <Segmented
                                data-testid="studio-mac-encoding"
                                size="small"
                                value={macDataEncoding}
                                onChange={(v) => setMacDataEncoding(v as "utf8" | "hex")}
                                options={[
                                    { value: "utf8", label: "UTF-8" },
                                    { value: "hex", label: "Hex" },
                                ]}
                            />
                        )}
                    </div>
                    <div className={compact ? "grid grid-cols-1 gap-3" : "grid grid-cols-1 md:grid-cols-2 gap-4"}>
                        <div>
                            <label className="block text-sm font-medium mb-1">{t("macCompute.macType")}</label>
                            <Select
                                data-testid="studio-mac-type"
                                className="w-full"
                                value={macType}
                                options={macTypes}
                                onChange={(v) => setMacType(v as MacType)}
                            />
                        </div>
                        {macType === "HMAC" && (
                            <div>
                                <label className="block text-sm font-medium mb-1">{t("macCompute.hashingAlgorithm")}</label>
                                <Select
                                    data-testid="studio-mac-hash"
                                    className="w-full"
                                    value={macHash}
                                    options={macHashingAlgorithms}
                                    onChange={setMacHash}
                                />
                            </div>
                        )}
                    </div>
                </div>
            )}

            {activeVerb === "hash" && (
                <div className="max-w-xs">
                    <label className="block text-sm font-medium mb-1">{t("symmetricHash.hashAlgorithm")}</label>
                    <Select
                        data-testid="studio-hash-algo"
                        className="w-full"
                        value={hashAlgo}
                        options={hashAlgorithms}
                        onChange={setHashAlgo}
                    />
                </div>
            )}

            {/* Input payload */}
            {activeVerb === "encapsulate" ? (
                <p className="text-sm text-gray-600 dark:text-gray-400" data-testid="studio-kem-encapsulate-hint">
                    {t("cryptoStudio.kemEncapsulateHint")}
                </p>
            ) : (
                <div className="space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                        <label className="text-sm font-medium">
                            {activeVerb === "decrypt" && !isFpeFlow
                                ? t("cryptoStudio.inputCiphertext")
                                : activeVerb === "decapsulate"
                                  ? t("cryptoStudio.inputEncapsulation")
                                  : t("cryptoStudio.inputPayload")}
                        </label>
                        {showInputModeToggle && (
                            <Segmented
                                data-testid="studio-input-mode"
                                size="small"
                                value={inputMode}
                                onChange={(v) => setInputMode(v as "text" | "file")}
                                options={[
                                    {
                                        value: "text",
                                        label: <span data-testid="studio-input-mode-text">{t("symmetricHash.textMode")}</span>,
                                    },
                                    {
                                        value: "file",
                                        label: <span data-testid="studio-input-mode-file">{t("symmetricHash.fileMode")}</span>,
                                    },
                                ]}
                            />
                        )}
                    </div>

                    {effectiveInputMode === "text" ? (
                        <Input.TextArea
                            data-testid="studio-input-text"
                            rows={compact ? 3 : 4}
                            value={payload}
                            onChange={(e) => setPayload(e.target.value)}
                            placeholder={
                                activeVerb === "decrypt" && !isFpeFlow
                                    ? t("cryptoStudio.placeholderBase64Ciphertext")
                                    : activeVerb === "decapsulate"
                                      ? t("cryptoStudio.placeholderBase64Encapsulation")
                                      : activeVerb === "mac" && macDataEncoding === "hex"
                                        ? t("macCompute.dataPlaceholder")
                                        : t("cryptoStudio.placeholderTextPayload")
                            }
                        />
                    ) : (
                        <Upload.Dragger
                            data-testid="studio-input-file"
                            fileList={[]}
                            maxCount={1}
                            showUploadList={false}
                            beforeUpload={(file) => {
                                const loadId = ++fileLoadIdRef.current;
                                if (file.size > MAX_UPLOAD_SIZE_BYTES) {
                                    const nextRev = fileRevision + 1;
                                    setFileRevision(nextRev);
                                    setFileBytes(null);
                                    setFileName(null);
                                    clearOutputs();
                                    setResultSnapshot({ ...currentSnapshot, fileBytes: null, fileRevision: nextRev });
                                    setErrorMsg(
                                        t("common:fileTooLarge", {
                                            size: formatFileSize(file.size),
                                            max: formatFileSize(MAX_UPLOAD_SIZE_BYTES),
                                        }),
                                    );
                                    return Upload.LIST_IGNORE;
                                }
                                setFileRevision((n) => n + 1);
                                setFileBytes(null);
                                setFileName(file.name);
                                void file.arrayBuffer().then((buf) => {
                                    if (loadId !== fileLoadIdRef.current) return;
                                    setFileBytes(new Uint8Array(buf));
                                    setFileRevision((n) => n + 1);
                                    setErrorMsg(null);
                                });
                                return false;
                            }}
                        >
                            <p className="ant-upload-drag-icon">
                                <InboxOutlined />
                            </p>
                            <p className="ant-upload-text">
                                {fileName
                                    ? `${fileName} (${formatFileSize(fileBytes?.byteLength ?? 0)})`
                                    : t("cryptoStudio.dropOrSelectFile")}
                            </p>
                        </Upload.Dragger>
                    )}
                </div>
            )}

            {/* Signature input for Verify */}
            {activeVerb === "verify" && (
                <div className="space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                        <label className="text-sm font-medium">{t("cryptoStudio.signatureLabel")}</label>
                        <Segmented
                            data-testid="studio-sig-mode"
                            size="small"
                            value={sigInputMode}
                            onChange={(v) => setSigInputMode(v as "text" | "file")}
                            options={[
                                { value: "text", label: t("symmetricHash.textMode") },
                                { value: "file", label: t("symmetricHash.fileMode") },
                            ]}
                        />
                    </div>
                    {sigInputMode === "text" ? (
                        <Input.TextArea
                            data-testid="studio-signature-input"
                            rows={2}
                            value={signatureText}
                            onChange={(e) => setSignatureText(e.target.value)}
                            placeholder={t("cryptoStudio.placeholderSignature")}
                        />
                    ) : (
                        <Upload.Dragger
                            data-testid="studio-signature-upload"
                            fileList={[]}
                            maxCount={1}
                            showUploadList={false}
                            beforeUpload={(file) => {
                                const loadId = ++sigFileLoadIdRef.current;
                                if (file.size > MAX_UPLOAD_SIZE_BYTES) {
                                    const nextRev = sigFileRevision + 1;
                                    setSigFileRevision(nextRev);
                                    setSigFileBytes(null);
                                    setSigFileName(null);
                                    clearOutputs();
                                    setResultSnapshot({ ...currentSnapshot, sigFileBytes: null, sigFileRevision: nextRev });
                                    setErrorMsg(
                                        t("common:fileTooLarge", {
                                            size: formatFileSize(file.size),
                                            max: formatFileSize(MAX_UPLOAD_SIZE_BYTES),
                                        }),
                                    );
                                    return Upload.LIST_IGNORE;
                                }
                                setSigFileRevision((n) => n + 1);
                                setSigFileBytes(null);
                                setSigFileName(file.name);
                                void file.arrayBuffer().then((buf) => {
                                    if (loadId !== sigFileLoadIdRef.current) return;
                                    setSigFileBytes(new Uint8Array(buf));
                                    setSigFileRevision((n) => n + 1);
                                    setErrorMsg(null);
                                });
                                return false;
                            }}
                        >
                            <p className="ant-upload-text">
                                {sigFileName
                                    ? `${sigFileName} (${formatFileSize(sigFileBytes?.byteLength ?? 0)})`
                                    : t("cryptoStudio.dropOrSelectSignature")}
                            </p>
                        </Upload.Dragger>
                    )}
                </div>
            )}

            {/* MAC tag input for MAC Verify */}
            {activeVerb === "mac" && effectiveMacSubMode === "verify" && (
                <div>
                    <label className="block text-sm font-medium mb-1">{t("macVerify.macDataLabel")}</label>
                    <Input
                        data-testid="studio-mac-tag-input"
                        value={macTagHex}
                        onChange={(e) => setMacTagHex(e.target.value)}
                        placeholder={t("macVerify.macDataPlaceholder")}
                    />
                </div>
            )}

            {/* Primary action bar */}
            <div className="flex flex-wrap items-center gap-2 pt-1">
                <Button
                    type="primary"
                    loading={running}
                    disabled={(Boolean(caps?.disabledReason) || verbBlockedByInactiveState) && activeVerb !== "hash"}
                    onClick={() => void handleRun()}
                    data-testid="studio-submit-btn"
                >
                    {activeVerb === "mac"
                        ? effectiveMacSubMode === "verify"
                            ? t("macVerify.submit")
                            : t("macCompute.submit")
                        : t(`cryptoStudio.verb.${activeVerb}`)}
                </Button>
                <Button icon={<ClearOutlined />} onClick={handleClear} data-testid="studio-clear-btn">
                    {t("cryptoStudio.clear")}
                </Button>
                {roundTripAction && (
                    <Button
                        icon={<SwapOutlined />}
                        onClick={() => onRoundTrip?.(roundTripAction.nextVerb, roundTripAction.buildHandoff(), object)}
                        data-testid="studio-roundtrip-btn"
                    >
                        {roundTripAction.label}
                    </Button>
                )}
            </div>

            {/* Error display */}
            {contextMatchesResult && errorMsg && <Alert data-testid="studio-error-alert" type="error" showIcon message={errorMsg} />}

            {/* Signature / MAC verification verdict */}
            {contextMatchesResult && verifyResult && (
                <Alert
                    data-testid="studio-verify-result"
                    type={verifyResult.valid ? "success" : "error"}
                    showIcon
                    icon={verifyResult.valid ? <CheckCircleOutlined /> : <CloseCircleOutlined />}
                    message={verifyResult.label}
                />
            )}

            {/* Output display (ciphertext, plaintext, signature, digest, or KEM encapsulation) */}
            {contextMatchesResult && (outputText !== null || outputIsBinary) && (
                <div className="space-y-2 pt-2 border-t border-gray-200 dark:border-gray-700" data-testid="studio-output-section">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-sm font-medium">
                            {activeVerb === "encapsulate" ? t("cryptoStudio.encapsulationOutput") : t("cryptoStudio.outputLabel")}
                        </span>
                        <Space size="small" wrap>
                            {outputText !== null && (
                                <Button
                                    size="small"
                                    icon={<CopyOutlined />}
                                    onClick={() => void copyText(outputText)}
                                    data-testid="studio-copy-output"
                                >
                                    {t("common:copy")}
                                </Button>
                            )}
                            {outputBytes && (
                                <Button
                                    size="small"
                                    icon={<DownloadOutlined />}
                                    onClick={() => downloadFile(outputBytes, outputDownloadName, "application/octet-stream")}
                                    data-testid="studio-download-output"
                                >
                                    {outputDownloadName}
                                </Button>
                            )}
                        </Space>
                    </div>
                    {outputIsBinary ? (
                        <p className="text-sm text-gray-600 dark:text-gray-400" data-testid="studio-output-binary">
                            {t("cryptoStudio.binaryOutputReady", { size: formatFileSize(outputBytes?.byteLength ?? 0) })}
                        </p>
                    ) : (
                        <pre
                            data-testid="studio-output"
                            className="p-3 rounded bg-gray-100 dark:bg-gray-800 font-mono text-sm whitespace-pre-wrap break-all max-h-56 overflow-auto"
                        >
                            {outputText}
                        </pre>
                    )}
                </div>
            )}

            {/* KEM shared secret output */}
            {contextMatchesResult && sharedSecretBytes && (
                <div className="space-y-2 pt-2 border-t border-gray-200 dark:border-gray-700" data-testid="studio-secret-section">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-sm font-medium">{t("cryptoStudio.sharedSecretOutput")}</span>
                        <Space size="small" wrap>
                            <Button
                                size="small"
                                icon={revealSecret ? <EyeInvisibleOutlined /> : <EyeOutlined />}
                                onClick={() => setRevealSecret((v) => !v)}
                                data-testid="studio-reveal-secret"
                            >
                                {revealSecret ? t("cryptoStudio.hideSecret") : t("cryptoStudio.revealSecret")}
                            </Button>
                            <Button
                                size="small"
                                icon={<CopyOutlined />}
                                onClick={() => void copyText(bytesToHex(sharedSecretBytes))}
                                data-testid="studio-copy-secret"
                            >
                                {t("common:copy")}
                            </Button>
                            <Button
                                size="small"
                                icon={<DownloadOutlined />}
                                onClick={() => downloadFile(sharedSecretBytes, "shared_secret.key", "application/octet-stream")}
                                data-testid="studio-download-secret"
                            >
                                shared_secret.key
                            </Button>
                        </Space>
                    </div>
                    <pre
                        data-testid="studio-secret-output"
                        className="p-3 rounded bg-gray-100 dark:bg-gray-800 font-mono text-sm whitespace-pre-wrap break-all"
                    >
                        {revealSecret ? bytesToHex(sharedSecretBytes) : "•".repeat(32)}
                    </pre>
                </div>
            )}
        </div>
    );
};

export default CryptoActionPanel;
