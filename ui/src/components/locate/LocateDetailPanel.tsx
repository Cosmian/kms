import { CloseOutlined, CopyOutlined, EllipsisOutlined } from "@ant-design/icons";
import { Alert, Button, Checkbox, Descriptions, Form, InputNumber, Spin, Table, Tabs, Tag, message } from "antd";
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router-dom";
import { getTags } from "../../utils/azureByok";
import { extractHsmLabel, withoutHsmLabel } from "../../utils/hsmLabel";
import type { CryptoVerb, StudioHandoff } from "../../utils/keyCapabilities";
import { getNoTTLVRequest, sendKmipRequest } from "../../utils/utils";
import * as wasm from "../../wasm/pkg";
import CryptoActionPanel from "../crypto/CryptoActionPanel";
import { LocateAttributesView, type CertificateSummary } from "./LocateAttributesView";
import type { LifecycleDialogKind } from "./LocateLifecycleDialog";
import {
    canDestroyRow,
    formatLocateUnixDate,
    isObjectDisabled,
    isPreActiveState,
    normalizeLocateState,
    resolveDisableToggleAction,
    resolveExportPath,
    revokeModeForRow,
    rowToObjectSummary,
    stateI18nKey,
    stateTagColor,
    supportsRotationOrRekey,
    type LocateObjectRow,
    type LocatePanelTab,
} from "./locateTypes";

const DETAIL_TIMEOUT_MS = 30_000;

interface AccessGrantRow {
    user_id: string;
    operations: string[];
}

export interface LocateLifecycleHandlers {
    onActivate: (uid: string) => Promise<void>;
    onToggleDisable: (row: LocateObjectRow) => Promise<void>;
    onToggleArchive: (row: LocateObjectRow) => Promise<void>;
    onOpenDialog: (kind: LifecycleDialogKind, row: LocateObjectRow, returnFocusEl?: HTMLElement | null) => void;
    onRefreshRow: (uid: string) => Promise<void>;
}

interface LocateDetailPanelProps {
    row: LocateObjectRow;
    activeTab: LocatePanelTab;
    onTabChange: (tab: LocatePanelTab) => void;
    onClose: () => void;
    serverUrl: string;
    isFips: boolean;
    panelVerb?: CryptoVerb;
    onVerbChange: (verb: CryptoVerb) => void;
    panelHandoff?: StudioHandoff | null;
    onRoundTrip: (nextVerb: CryptoVerb, handoff: Omit<StudioHandoff, "id">) => void;
    onInspectUid: (uid: string) => void;
    lifecycle: LocateLifecycleHandlers;
    refreshVersion: number;
    rekeyNewUid?: string | null;
}

const LocateDetailPanelInner: React.FC<LocateDetailPanelProps> = ({
    row,
    activeTab,
    onTabChange,
    onClose,
    serverUrl,
    isFips,
    panelVerb,
    onVerbChange,
    panelHandoff,
    onRoundTrip,
    onInspectUid,
    lifecycle,
    refreshVersion,
    rekeyNewUid,
}) => {
    const { t } = useTranslation("locate");
    const navigate = useNavigate();
    const [messageApi, messageContextHolder] = message.useMessage();

    const objectSummary = useMemo(() => rowToObjectSummary(row), [row]);
    const isArchived = row.meta?.archive_date != null;
    const isDisabled = isObjectDisabled(row.meta);
    const exportPath = useMemo(() => resolveExportPath(row, isFips), [row, isFips]);
    const disableToggleAction = resolveDisableToggleAction(row);
    const canRotateOrRekey = useMemo(() => supportsRotationOrRekey(row, isFips), [row, isFips]);
    const revokeMode = revokeModeForRow(row);
    const destroyAllowed = canDestroyRow(row);
    const alreadyEnrolled = Boolean(row.meta?.rotate_name);

    // Attributes tab state (cancelled via AbortController on selection change or unmount)
    const [attributesLoading, setAttributesLoading] = useState(false);
    const [attributesError, setAttributesError] = useState<string | null>(null);
    const [attributesData, setAttributesData] = useState<Map<string, unknown>>(new Map());
    const [attributesHsmLabel, setAttributesHsmLabel] = useState<string | undefined>(undefined);
    const [certSummary, setCertSummary] = useState<CertificateSummary | null>(null);
    const [certExportDenied, setCertExportDenied] = useState(false);
    const [attributesReloadTick, setAttributesReloadTick] = useState(0);

    // Access tab state (cancelled via AbortController on selection change or unmount)
    const [accessLoading, setAccessLoading] = useState(false);
    const [accessError, setAccessError] = useState<string | null>(null);
    const [accessRows, setAccessRows] = useState<AccessGrantRow[]>([]);

    // Rotation policy form state
    const [enrollKeyset, setEnrollKeyset] = useState<boolean>(Boolean(row.meta?.rotate_name));
    const [rotateIntervalInput, setRotateIntervalInput] = useState<number | null>(row.meta?.rotate_interval ?? null);
    const [rotateOffsetInput, setRotateOffsetInput] = useState<number | null>(row.meta?.rotate_offset ?? null);
    const [rotationSaving, setRotationSaving] = useState(false);
    const [rotationFeedback, setRotationFeedback] = useState<{ type: "success" | "error"; text: string } | null>(null);

    // Lifecycle tab state (panel is keyed by row.object_id, so switching keys resets state cleanly)
    const [busyAction, setBusyAction] = useState<string | null>(null);
    const [lifecycleFeedback, setLifecycleFeedback] = useState<{ type: "success" | "error"; text: string } | null>(null);
    const currentUidRef = useRef(row.object_id);
    currentUidRef.current = row.object_id;

    // Sync initial rotation metadata when an unenriched row finishes loading, without wiping feedback banners.
    const syncedInitialMetaRef = useRef(row.meta !== undefined);
    useEffect(() => {
        if (!syncedInitialMetaRef.current && row.meta !== undefined) {
            syncedInitialMetaRef.current = true;
            setEnrollKeyset(Boolean(row.meta.rotate_name));
            setRotateIntervalInput((row.meta.rotate_interval as number | undefined) ?? null);
            setRotateOffsetInput((row.meta.rotate_offset as number | undefined) ?? null);
        } else if (row.meta?.rotate_name) {
            setEnrollKeyset(true);
        }
    }, [row.meta]);

    // Load full attributes (and X.509 certificate summary when applicable) when Attributes tab is active
    useEffect(() => {
        if (activeTab !== "attributes") return;
        const controller = new AbortController();
        setAttributesLoading(true);
        setAttributesError(null);
        setAttributesData(new Map());
        setAttributesHsmLabel(undefined);
        setCertSummary(null);
        setCertExportDenied(false);

        (async () => {
            try {
                const req = wasm.get_attributes_ttlv_request(row.object_id);
                const respStr = await sendKmipRequest(req, serverUrl, {
                    timeoutMs: DETAIL_TIMEOUT_MS,
                    signal: controller.signal,
                });
                if (controller.signal.aborted || !respStr) return;
                const parsed = await wasm.parse_get_attributes_ttlv_response(respStr, []);
                if (controller.signal.aborted) return;
                const m: Map<string, unknown> =
                    parsed instanceof Map
                        ? parsed
                        : parsed && typeof parsed === "object"
                          ? new Map<string, unknown>(Object.entries(parsed as Record<string, unknown>))
                          : new Map();
                const hsmLbl = extractHsmLabel(m);
                if (hsmLbl !== undefined) {
                    try {
                        const tagsResp = await sendKmipRequest(
                            wasm.get_attributes_ttlv_request_with_options(row.object_id, true),
                            serverUrl,
                            { timeoutMs: DETAIL_TIMEOUT_MS, signal: controller.signal },
                        );
                        if (tagsResp && !controller.signal.aborted) {
                            const tagAttrs = await wasm.parse_get_attributes_ttlv_response(tagsResp, ["vendor_attributes"]);
                            const tags = getTags(tagAttrs);
                            if (tags.length) m.set("Tag", tags);
                        }
                    } catch {
                        /* attributes still render even if HSM vendor tags cannot be read */
                    }
                }
                if (controller.signal.aborted) return;
                // Show attributes immediately without waiting on certificate export (N2).
                setAttributesHsmLabel(hsmLbl);
                setAttributesData(hsmLbl === undefined ? m : withoutHsmLabel(m));
                setAttributesLoading(false);

                const objType = String(m.get("ObjectType") ?? row.attributes?.ObjectType ?? row.meta?.object_type ?? "");
                if (objType === "Certificate" && !controller.signal.aborted) {
                    try {
                        const certReq = wasm.export_certificate_ttlv_request(row.object_id, "JsonTtlv", undefined);
                        const certRespStr = await sendKmipRequest(certReq, serverUrl, {
                            timeoutMs: DETAIL_TIMEOUT_MS,
                            signal: controller.signal,
                        });
                        if (certRespStr && !controller.signal.aborted) {
                            const summary = wasm.parse_certificate_summary_from_export_ttlv_response(certRespStr) as CertificateSummary;
                            if (summary && typeof summary.not_after_ms === "number") {
                                setCertSummary(summary);
                            }
                        }
                    } catch (certErr) {
                        if (!controller.signal.aborted && !(certErr instanceof DOMException && certErr.name === "AbortError")) {
                            setCertExportDenied(true);
                        }
                    }
                }
            } catch (e) {
                if (controller.signal.aborted || (e instanceof DOMException && e.name === "AbortError")) return;
                setAttributesError(e instanceof Error ? e.message : String(e));
            } finally {
                if (!controller.signal.aborted) {
                    setAttributesLoading(false);
                }
            }
        })();

        return () => controller.abort();
    }, [activeTab, row.attributes?.ObjectType, row.meta?.object_type, row.object_id, serverUrl, refreshVersion, attributesReloadTick]);

    // Load delegated access grants when Access tab is active
    useEffect(() => {
        if (activeTab !== "access") return;
        const controller = new AbortController();
        setAccessLoading(true);
        setAccessError(null);
        setAccessRows([]);

        (async () => {
            try {
                const resp = (await getNoTTLVRequest(
                    `/access/list/${encodeURIComponent(row.object_id)}`,
                    serverUrl,
                    DETAIL_TIMEOUT_MS,
                    controller.signal,
                )) as AccessGrantRow[];
                if (controller.signal.aborted) return;
                setAccessRows(Array.isArray(resp) ? resp : []);
            } catch (e) {
                if (controller.signal.aborted) return;
                setAccessError(e instanceof Error ? e.message : String(e));
            } finally {
                if (!controller.signal.aborted) {
                    setAccessLoading(false);
                }
            }
        })();

        return () => controller.abort();
    }, [activeTab, row.object_id, serverUrl, refreshVersion]);

    const runLifecycleAction = useCallback(
        async (actionKey: string, task: () => Promise<string | void>) => {
            const uidAtStart = currentUidRef.current;
            setBusyAction(actionKey);
            setLifecycleFeedback(null);
            try {
                const customMsg = await task();
                if (currentUidRef.current === uidAtStart) {
                    setLifecycleFeedback({ type: "success", text: customMsg || t("actionCompleted") });
                }
            } catch (e) {
                if (currentUidRef.current === uidAtStart) {
                    setLifecycleFeedback({
                        type: "error",
                        text: e instanceof Error ? e.message : String(e),
                    });
                }
            } finally {
                if (currentUidRef.current === uidAtStart) {
                    setBusyAction(null);
                }
            }
        },
        [t],
    );

    const handleSaveRotationPolicy = useCallback(async () => {
        const uidAtStart = row.object_id;
        setRotationSaving(true);
        setRotationFeedback(null);
        try {
            if (!alreadyEnrolled && enrollKeyset) {
                const cleanName = uidAtStart.includes("@") ? uidAtStart.split("@")[0] : uidAtStart;
                await sendKmipRequest(wasm.set_rotate_name_ttlv_request(uidAtStart, cleanName), serverUrl, {
                    timeoutMs: DETAIL_TIMEOUT_MS,
                });
            }
            await sendKmipRequest(wasm.set_rotate_interval_ttlv_request(uidAtStart, BigInt(rotateIntervalInput ?? 0)), serverUrl, {
                timeoutMs: DETAIL_TIMEOUT_MS,
            });
            if (rotateOffsetInput != null || row.meta?.rotate_offset != null) {
                await sendKmipRequest(wasm.set_rotate_offset_ttlv_request(uidAtStart, BigInt(rotateOffsetInput ?? 0)), serverUrl, {
                    timeoutMs: DETAIL_TIMEOUT_MS,
                });
            }
            await lifecycle.onRefreshRow(uidAtStart);
            if (currentUidRef.current === uidAtStart) {
                setRotationFeedback({ type: "success", text: t("workspace.rotation.policySaved") });
            }
        } catch (e) {
            if (currentUidRef.current === uidAtStart) {
                setRotationFeedback({ type: "error", text: e instanceof Error ? e.message : String(e) });
            }
        } finally {
            if (currentUidRef.current === uidAtStart) {
                setRotationSaving(false);
            }
        }
    }, [
        alreadyEnrolled,
        enrollKeyset,
        lifecycle,
        rotateIntervalInput,
        rotateOffsetInput,
        row.meta?.rotate_offset,
        row.object_id,
        serverUrl,
        t,
    ]);

    const accessColumns = useMemo(
        () => [
            { title: t("workspace.access.user"), dataIndex: "user_id", key: "user_id" },
            {
                title: t("workspace.access.operations"),
                dataIndex: "operations",
                key: "operations",
                render: (ops: string[]) => (Array.isArray(ops) ? ops.join(", ") : ""),
            },
        ],
        [t],
    );

    const summaryPieces = [
        row.attributes?.ObjectType ?? row.meta?.object_type,
        row.meta?.cryptographic_algorithm as string | undefined,
        row.meta?.cryptographic_length ? t("bits", { len: row.meta.cryptographic_length }) : null,
    ].filter(Boolean);

    return (
        <div className="flex flex-col h-full pl-4" data-testid="locate-detail-panel">
            {messageContextHolder}
            <div className="flex items-start justify-between gap-2 pb-3 border-b border-gray-200 dark:border-gray-700">
                <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex items-center gap-1.5">
                        <span className="font-mono text-xs font-semibold break-all" data-testid="locate-panel-uid">
                            {row.object_id}
                        </span>
                        <Button
                            type="text"
                            size="small"
                            icon={<CopyOutlined />}
                            aria-label={t("workspace.copyUid")}
                            data-testid="locate-panel-copy-uid"
                            onClick={() => {
                                void navigator.clipboard.writeText(row.object_id);
                                void messageApi.success(t("workspace.copiedUid"));
                            }}
                        />
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 text-xs text-gray-500 dark:text-gray-400">
                        <Tag color={stateTagColor(row.state)} className="m-0">
                            {t(stateI18nKey(row.state))}
                        </Tag>
                        {isDisabled && (
                            <Tag color="volcano" className="m-0" data-testid="locate-panel-disabled-tag">
                                {t("storage.disabled")}
                            </Tag>
                        )}
                        {isArchived && (
                            <Tag color="purple" className="m-0" data-testid="locate-panel-archived-tag">
                                {t("storage.archived")}
                            </Tag>
                        )}
                        <span>{summaryPieces.join(" · ")}</span>
                    </div>
                </div>
                <Button
                    type="text"
                    size="small"
                    icon={<CloseOutlined />}
                    aria-label={t("close")}
                    data-testid="locate-panel-close"
                    onClick={onClose}
                />
            </div>

            <Tabs
                activeKey={activeTab}
                onChange={(k) => onTabChange(k as LocatePanelTab)}
                size="small"
                tabBarGutter={18}
                more={{ icon: <EllipsisOutlined />, trigger: ["click", "hover"] }}
                className="flex-1"
                items={[
                    {
                        key: "crypto",
                        label: <span data-testid="locate-tab-crypto">{t("workspace.tabs.crypto")}</span>,
                        children: (
                            <div className="pt-1">
                                <CryptoActionPanel
                                    compact
                                    object={objectSummary}
                                    keyId={row.object_id}
                                    verb={panelVerb}
                                    onVerbChange={onVerbChange}
                                    handoff={panelHandoff}
                                    onRoundTrip={onRoundTrip}
                                />
                            </div>
                        ),
                    },
                    {
                        key: "attributes",
                        label: <span data-testid="locate-tab-attributes">{t("workspace.tabs.attributes")}</span>,
                        children: (
                            <div className="space-y-3 pt-1">
                                <div className="flex flex-wrap gap-2">
                                    <Button size="small" onClick={() => navigate("/attributes/set", { state: { uid: row.object_id } })}>
                                        {t("workspace.attributesActions.set")}
                                    </Button>
                                    <Button size="small" onClick={() => navigate("/attributes/modify", { state: { uid: row.object_id } })}>
                                        {t("workspace.attributesActions.modify")}
                                    </Button>
                                    <Button size="small" onClick={() => setAttributesReloadTick((n) => n + 1)}>
                                        {t("workspace.attributesActions.reload")}
                                    </Button>
                                </div>
                                {attributesLoading ? (
                                    <div className="py-6 flex justify-center">
                                        <Spin />
                                    </div>
                                ) : attributesError ? (
                                    <Alert type="error" showIcon message={attributesError} />
                                ) : (
                                    <>
                                        {attributesHsmLabel && (
                                            <div data-testid="locate-details-hsm-label">
                                                <span className="font-semibold">{t("hsmLabel")}: </span>
                                                <code>{attributesHsmLabel}</code>
                                            </div>
                                        )}
                                        {attributesData.size > 0 || certSummary || certExportDenied ? (
                                            <LocateAttributesView
                                                data={attributesData}
                                                certSummary={certSummary}
                                                certExportDenied={certExportDenied}
                                                onInspectUid={onInspectUid}
                                            />
                                        ) : (
                                            <div className="text-xs text-gray-500 dark:text-gray-400">{t("noAttributesFound")}</div>
                                        )}
                                    </>
                                )}
                            </div>
                        ),
                    },
                    {
                        key: "rotation",
                        label: <span data-testid="locate-tab-rotation">{t("workspace.tabs.rotation")}</span>,
                        children: (
                            <div className="space-y-4 pt-1">
                                <Descriptions size="small" column={1} bordered>
                                    <Descriptions.Item label={t("workspace.rotation.keysetName")}>
                                        {row.meta?.rotate_name ? (
                                            <span className="font-mono text-xs">{row.meta.rotate_name}</span>
                                        ) : (
                                            t("workspace.rotation.notConfigured")
                                        )}
                                    </Descriptions.Item>
                                    <Descriptions.Item label={t("workspace.rotation.interval")}>
                                        {row.meta?.rotate_interval != null
                                            ? t("workspace.rotation.secondsValue", { sec: row.meta.rotate_interval })
                                            : "—"}
                                    </Descriptions.Item>
                                    <Descriptions.Item label={t("workspace.rotation.offset")}>
                                        {row.meta?.rotate_offset != null
                                            ? t("workspace.rotation.secondsValue", { sec: row.meta.rotate_offset })
                                            : "—"}
                                    </Descriptions.Item>
                                    <Descriptions.Item label={t("workspace.rotation.generation")}>
                                        {row.meta?.rotate_generation ?? "—"}
                                    </Descriptions.Item>
                                    <Descriptions.Item label={t("workspace.rotation.lastRotated")}>
                                        {typeof row.meta?.rotate_date === "number" ? formatLocateUnixDate(row.meta.rotate_date) : "—"}
                                    </Descriptions.Item>
                                </Descriptions>

                                {canRotateOrRekey ? (
                                    <div className="space-y-3 pt-2 border-t border-gray-200 dark:border-gray-700">
                                        <div className="text-xs font-medium">{t("workspace.rotation.policyTitle")}</div>
                                        {rotationFeedback && (
                                            <Alert
                                                type={rotationFeedback.type}
                                                showIcon
                                                message={rotationFeedback.text}
                                                closable
                                                onClose={() => setRotationFeedback(null)}
                                            />
                                        )}
                                        <Form layout="vertical" size="small">
                                            <Form.Item
                                                className="mb-2"
                                                extra={
                                                    alreadyEnrolled
                                                        ? t("workspace.rotation.enrolledLockedHint", {
                                                              name: String(row.meta?.rotate_name),
                                                          })
                                                        : undefined
                                                }
                                            >
                                                <Checkbox
                                                    checked={alreadyEnrolled || enrollKeyset}
                                                    disabled={alreadyEnrolled}
                                                    onChange={(e) => setEnrollKeyset(e.target.checked)}
                                                >
                                                    {t("workspace.rotation.enrollKeyset")}
                                                </Checkbox>
                                            </Form.Item>
                                            <Form.Item label={t("workspace.rotation.intervalInput")} className="mb-2">
                                                <InputNumber
                                                    min={0}
                                                    className="w-full"
                                                    aria-label={t("workspace.rotation.intervalInput")}
                                                    value={rotateIntervalInput}
                                                    onChange={(v) => setRotateIntervalInput(v)}
                                                    data-testid="locate-rotation-interval-input"
                                                />
                                            </Form.Item>
                                            <Form.Item label={t("workspace.rotation.offsetInput")} className="mb-3">
                                                <InputNumber
                                                    min={0}
                                                    className="w-full"
                                                    aria-label={t("workspace.rotation.offsetInput")}
                                                    value={rotateOffsetInput}
                                                    onChange={(v) => setRotateOffsetInput(v)}
                                                    data-testid="locate-rotation-offset-input"
                                                />
                                            </Form.Item>
                                            <Button
                                                type="primary"
                                                size="small"
                                                loading={rotationSaving}
                                                onClick={() => void handleSaveRotationPolicy()}
                                                data-testid="locate-save-rotation-btn"
                                            >
                                                {t("workspace.rotation.savePolicy")}
                                            </Button>
                                        </Form>
                                    </div>
                                ) : (
                                    <Alert type="info" showIcon message={t("workspace.rotation.unsupportedObject")} />
                                )}
                            </div>
                        ),
                    },
                    {
                        key: "access",
                        label: <span data-testid="locate-tab-access">{t("workspace.tabs.access")}</span>,
                        children: (
                            <div className="space-y-3 pt-1">
                                <div className="flex justify-end">
                                    <Button
                                        size="small"
                                        data-testid="locate-manage-access-btn"
                                        onClick={() => navigate("/access-rights/grant", { state: { uid: row.object_id } })}
                                    >
                                        {t("workspace.access.manageGrants")}
                                    </Button>
                                </div>
                                {accessLoading ? (
                                    <div className="py-6 flex justify-center">
                                        <Spin />
                                    </div>
                                ) : accessError ? (
                                    <Alert type="warning" showIcon message={accessError} />
                                ) : accessRows.length === 0 ? (
                                    <div className="text-xs text-gray-500 dark:text-gray-400">{t("workspace.access.empty")}</div>
                                ) : (
                                    <Table
                                        size="small"
                                        dataSource={accessRows}
                                        columns={accessColumns}
                                        rowKey="user_id"
                                        pagination={false}
                                        scroll={{ x: "max-content" }}
                                    />
                                )}
                            </div>
                        ),
                    },
                    {
                        key: "lifecycle",
                        label: <span data-testid="locate-tab-lifecycle">{t("workspace.tabs.lifecycle")}</span>,
                        children: (
                            <div className="space-y-4 pt-1">
                                {(lifecycleFeedback || rekeyNewUid) && (
                                    <Alert
                                        type={lifecycleFeedback?.type ?? "success"}
                                        showIcon
                                        message={
                                            lifecycleFeedback?.text ?? t("workspace.lifecycle.rekeyCreated", { uid: rekeyNewUid ?? "" })
                                        }
                                        data-testid="locate-lifecycle-feedback"
                                        action={
                                            rekeyNewUid ? (
                                                <Button
                                                    size="small"
                                                    type="link"
                                                    data-testid="locate-inspect-rekey-btn"
                                                    onClick={() => onInspectUid(rekeyNewUid)}
                                                >
                                                    {t("workspace.lifecycle.inspectNewKey")}
                                                </Button>
                                            ) : undefined
                                        }
                                    />
                                )}

                                <div className="flex flex-wrap gap-2">
                                    {isPreActiveState(row.state) && (
                                        <Button
                                            type="primary"
                                            size="small"
                                            loading={busyAction === "activate"}
                                            data-testid="locate-action-activate"
                                            onClick={() => void runLifecycleAction("activate", () => lifecycle.onActivate(row.object_id))}
                                        >
                                            {t("workspace.lifecycle.activate")}
                                        </Button>
                                    )}

                                    {disableToggleAction && (
                                        <Button
                                            size="small"
                                            loading={busyAction === "disable-enable"}
                                            data-testid={
                                                disableToggleAction === "disable" ? "locate-action-disable" : "locate-action-enable"
                                            }
                                            onClick={() => void runLifecycleAction("disable-enable", () => lifecycle.onToggleDisable(row))}
                                        >
                                            {disableToggleAction === "disable"
                                                ? t("workspace.lifecycle.disable")
                                                : t("workspace.lifecycle.enable")}
                                        </Button>
                                    )}

                                    <Button
                                        size="small"
                                        loading={busyAction === "archive-recover"}
                                        data-testid={isArchived ? "locate-action-recover" : "locate-action-archive"}
                                        onClick={() => void runLifecycleAction("archive-recover", () => lifecycle.onToggleArchive(row))}
                                    >
                                        {isArchived ? t("workspace.lifecycle.recover") : t("workspace.lifecycle.archive")}
                                    </Button>

                                    {canRotateOrRekey && !isDisabled && normalizeLocateState(row.state) === "Active" && (
                                        <Button
                                            size="small"
                                            data-testid="locate-action-rekey"
                                            onClick={(e) => lifecycle.onOpenDialog("rekey", row, e.currentTarget)}
                                        >
                                            {t("workspace.lifecycle.rekey")}
                                        </Button>
                                    )}

                                    {exportPath && (
                                        <Button
                                            size="small"
                                            data-testid="locate-action-export"
                                            onClick={() => navigate(exportPath, { state: { uid: row.object_id } })}
                                        >
                                            {t("workspace.lifecycle.export")}
                                        </Button>
                                    )}
                                </div>

                                <div className="pt-3 border-t border-gray-200 dark:border-gray-700 space-y-2">
                                    <div className="text-xs text-gray-500 dark:text-gray-400">{t("workspace.lifecycle.dangerZone")}</div>
                                    <div className="flex flex-wrap items-center gap-2">
                                        {revokeMode !== null && (
                                            <Button
                                                size="small"
                                                data-testid="locate-action-revoke"
                                                onClick={(e) => lifecycle.onOpenDialog("revoke", row, e.currentTarget)}
                                            >
                                                {t("workspace.lifecycle.revoke")}
                                            </Button>
                                        )}

                                        <Button
                                            danger
                                            size="small"
                                            disabled={!destroyAllowed}
                                            title={!destroyAllowed ? t("workspace.lifecycle.revokeFirst") : undefined}
                                            data-testid="locate-action-destroy"
                                            onClick={(e) => lifecycle.onOpenDialog("destroy", row, e.currentTarget)}
                                        >
                                            {t("workspace.lifecycle.destroy")}
                                        </Button>
                                        {!destroyAllowed && normalizeLocateState(row.state) === "Active" && (
                                            <span className="text-xs text-gray-500 dark:text-gray-400">
                                                {t("workspace.lifecycle.revokeFirst")}
                                            </span>
                                        )}
                                    </div>
                                </div>
                            </div>
                        ),
                    },
                ]}
            />
        </div>
    );
};

export const LocateDetailPanel = React.memo(LocateDetailPanelInner);
