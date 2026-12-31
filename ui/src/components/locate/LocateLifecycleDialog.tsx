import { Alert, Button, Input, Modal, Select } from "antd";
import React, { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { normalizeLocateState, objectNounKind, pairedKeyUid, revokeModeForRow, type LocateObjectRow } from "./locateTypes";

export type LifecycleDialogKind = "rekey" | "revoke" | "destroy";

export interface PendingLifecycleDialog {
    kind: LifecycleDialogKind;
    row: LocateObjectRow;
    returnFocusEl?: HTMLElement | null;
}

interface LocateLifecycleDialogProps {
    dialog: PendingLifecycleDialog | null;
    onClose: () => void;
    onConfirmRekey: (row: LocateObjectRow) => Promise<string | null>;
    onConfirmRevoke: (row: LocateObjectRow, reasonCode: string, reasonMessage: string) => Promise<void>;
    onConfirmDestroy: (row: LocateObjectRow) => Promise<void>;
    onRekeyCompleted?: (uid: string, newUid: string | null) => void;
    onFeedback: (msg: string) => void;
}

export const LocateLifecycleDialog: React.FC<LocateLifecycleDialogProps> = ({
    dialog,
    onClose,
    onConfirmRekey,
    onConfirmRevoke,
    onConfirmDestroy,
    onRekeyCompleted,
    onFeedback,
}) => {
    const { t } = useTranslation(["locate", "actions", "common"]);
    const cancelBtnRef = useRef<HTMLButtonElement | null>(null);

    const lastDialogRef = useRef<PendingLifecycleDialog | null>(dialog);
    if (dialog) {
        lastDialogRef.current = dialog;
    }
    const activeDialog = dialog ?? lastDialogRef.current;

    const prevDialogRef = useRef<PendingLifecycleDialog | null>(null);
    useEffect(() => {
        const prev = prevDialogRef.current;
        prevDialogRef.current = dialog;
        if (!dialog && prev?.returnFocusEl) {
            const target = prev.returnFocusEl;
            const timer = setTimeout(() => {
                if (target.isConnected) target.focus();
            }, 50);
            return () => clearTimeout(timer);
        }
    }, [dialog]);

    const revokeMode = activeDialog?.kind === "revoke" ? revokeModeForRow(activeDialog.row) : null;
    const defaultReason = revokeMode === "compromise-only" ? "key-compromise" : "unspecified";

    const [reasonCode, setReasonCode] = useState<string>(defaultReason);
    const [reasonMessage, setReasonMessage] = useState<string>("");
    const [submitting, setSubmitting] = useState(false);
    const [errorText, setErrorText] = useState<string | null>(null);

    useEffect(() => {
        if (!dialog) return;
        const mode = dialog.kind === "revoke" ? revokeModeForRow(dialog.row) : null;
        setReasonCode(mode === "compromise-only" ? "key-compromise" : "unspecified");
        setReasonMessage("");
        setSubmitting(false);
        setErrorText(null);
        let tries = 0;
        let raf = requestAnimationFrame(function focusCancel() {
            cancelBtnRef.current?.focus();
            if (document.activeElement !== cancelBtnRef.current && ++tries < 30) {
                raf = requestAnimationFrame(focusCancel);
            }
        });
        return () => cancelAnimationFrame(raf);
    }, [dialog]);

    useEffect(() => {
        if (!dialog) return;
        const onKeyDown = (e: KeyboardEvent) => {
            if (e.key === "Escape" && !e.defaultPrevented && !submitting) {
                if (document.querySelector(".ant-select-dropdown:not(.ant-select-dropdown-hidden)")) return;
                e.preventDefault();
                e.stopPropagation();
                onClose();
            }
        };
        window.addEventListener("keydown", onKeyDown, true);
        return () => window.removeEventListener("keydown", onKeyDown, true);
    }, [dialog, onClose, submitting]);

    const reasonOptions = useMemo(() => {
        const compromiseOptions = [
            { value: "key-compromise", label: t("actions:objectsRevoke.optionKeyCompromise") },
            { value: "ca-compromise", label: t("actions:objectsRevoke.optionCaCompromise") },
        ];
        if (revokeMode === "compromise-only") return compromiseOptions;
        return [
            { value: "unspecified", label: t("actions:objectsRevoke.optionUnspecified") },
            ...compromiseOptions,
            { value: "affiliation-changed", label: t("actions:objectsRevoke.optionAffiliationChanged") },
            { value: "superseded", label: t("actions:objectsRevoke.optionSuperseded") },
            { value: "cessation-of-operation", label: t("actions:objectsRevoke.optionCessation") },
            { value: "privilege-withdrawn", label: t("actions:objectsRevoke.optionPrivilegeWithdrawn") },
        ];
    }, [revokeMode, t]);

    const kind = activeDialog?.kind ?? "revoke";
    const row = activeDialog?.row ?? { object_id: "" };
    const nounKind = objectNounKind(row);
    const pairedUid = pairedKeyUid(row);
    const isCompromiseReason = reasonCode === "key-compromise" || reasonCode === "ca-compromise";
    const revokeTargetState = isCompromiseReason ? t("state.compromised") : t("state.deactivated");
    const destroyTargetState = normalizeLocateState(row.state) === "Compromised" ? t("state.destroyedCompromised") : t("state.destroyed");

    const title =
        kind === "rekey"
            ? t("workspace.lifecycle.rekeyTitle", { uid: row.object_id })
            : kind === "revoke"
              ? t("workspace.lifecycle.revokeTitle", { uid: row.object_id })
              : t("workspace.lifecycle.destroyTitle", { uid: row.object_id });

    const confirmTestId =
        kind === "rekey" ? "locate-confirm-rekey" : kind === "revoke" ? "locate-confirm-revoke" : "locate-confirm-destroy";

    const revokeBtnKey =
        nounKind === "certificate"
            ? "workspace.lifecycle.revokeCertBtn"
            : nounKind === "key"
              ? "workspace.lifecycle.revokeKeyBtn"
              : "workspace.lifecycle.revokeObjectBtn";
    const destroyBtnKey =
        nounKind === "certificate"
            ? "workspace.lifecycle.destroyCertBtn"
            : nounKind === "key"
              ? "workspace.lifecycle.destroyKeyBtn"
              : "workspace.lifecycle.destroyObjectBtn";

    const confirmLabel = kind === "rekey" ? t("workspace.lifecycle.rekey") : kind === "revoke" ? t(revokeBtnKey) : t(destroyBtnKey);

    const handleConfirm = async () => {
        if (!dialog) return;
        setSubmitting(true);
        setErrorText(null);
        try {
            if (dialog.kind === "rekey") {
                const newUid = await onConfirmRekey(dialog.row);
                onRekeyCompleted?.(dialog.row.object_id, newUid);
            } else if (dialog.kind === "revoke") {
                const note = reasonMessage.trim() || "User-initiated revoke";
                await onConfirmRevoke(dialog.row, reasonCode, note);
            } else {
                await onConfirmDestroy(dialog.row);
            }
            onClose();
        } catch (e) {
            const msg = e instanceof Error ? e.message : String(e);
            setErrorText(msg);
            onFeedback(msg);
        } finally {
            setSubmitting(false);
        }
    };

    return (
        <Modal
            open={dialog !== null}
            focusTriggerAfterClose={!activeDialog?.returnFocusEl}
            title={<span className="font-semibold break-all">{title}</span>}
            onCancel={() => {
                if (!submitting) onClose();
            }}
            afterOpenChange={(open) => {
                if (open) {
                    cancelBtnRef.current?.focus();
                } else {
                    const target = lastDialogRef.current?.returnFocusEl;
                    if (target) {
                        setTimeout(() => {
                            if (target.isConnected) target.focus();
                        }, 30);
                    }
                }
            }}
            footer={
                <div className="flex justify-end gap-2">
                    <Button ref={cancelBtnRef} data-testid="locate-dialog-cancel" disabled={submitting} onClick={onClose}>
                        {t("common:cancel", { defaultValue: "Cancel" })}
                    </Button>
                    <Button
                        type="primary"
                        danger={kind !== "rekey"}
                        loading={submitting}
                        data-testid={confirmTestId}
                        onClick={() => void handleConfirm()}
                    >
                        {confirmLabel}
                    </Button>
                </div>
            }
        >
            <div className="space-y-3 text-sm">
                {errorText && <Alert type="error" showIcon message={errorText} data-testid="locate-dialog-error" />}

                {kind === "rekey" && <p>{t("workspace.lifecycle.rekeyBody", { uid: row.object_id })}</p>}

                {kind === "revoke" && (
                    <>
                        {pairedUid && <Alert type="warning" showIcon message={t("workspace.lifecycle.revokePairWarning", { pairedUid })} />}
                        {nounKind === "certificate" && (
                            <Alert
                                type="info"
                                showIcon
                                data-testid="locate-revoke-cert-note"
                                message={t("workspace.lifecycle.revokeCertKeysKept")}
                            />
                        )}
                        <div>
                            <label className="block text-xs font-medium mb-1">{t("workspace.lifecycle.revokeReasonLabel")}</label>
                            <Select
                                className="w-full"
                                value={reasonCode}
                                options={reasonOptions}
                                onChange={(v) => setReasonCode(v)}
                                data-testid="locate-revoke-reason-select"
                            />
                        </div>
                        <div>
                            <label className="block text-xs font-medium mb-1">{t("workspace.lifecycle.revokeMessageLabel")}</label>
                            <Input
                                value={reasonMessage}
                                onChange={(e) => setReasonMessage(e.target.value)}
                                placeholder={t("workspace.lifecycle.revokeMessagePlaceholder")}
                                data-testid="locate-revoke-message-input"
                            />
                        </div>
                        <p className="text-xs text-gray-600 dark:text-gray-400">
                            {t("workspace.lifecycle.revokeResultState", { state: revokeTargetState })}
                        </p>
                    </>
                )}

                {kind === "destroy" && <p>{t("workspace.lifecycle.destroyBody", { uid: row.object_id, state: destroyTargetState })}</p>}
            </div>
        </Modal>
    );
};
