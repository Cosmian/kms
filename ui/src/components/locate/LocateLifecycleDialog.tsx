import { Alert, Button, Input, Modal, Select } from "antd";
import React, { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { normalizeLocateState, pairedKeyUid, revokeModeForRow, type LocateObjectRow } from "./locateTypes";

export type LifecycleDialogKind = "rekey" | "revoke" | "destroy";

export interface PendingLifecycleDialog {
    kind: LifecycleDialogKind;
    row: LocateObjectRow;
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

    const revokeMode = dialog?.kind === "revoke" ? revokeModeForRow(dialog.row) : null;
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
    }, [dialog]);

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

    if (!dialog) return null;

    const { kind, row } = dialog;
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

    const confirmLabel =
        kind === "rekey"
            ? t("workspace.lifecycle.rekey")
            : kind === "revoke"
              ? t("workspace.lifecycle.revokeKeyBtn")
              : t("workspace.lifecycle.destroyKeyBtn");

    const handleConfirm = async () => {
        setSubmitting(true);
        setErrorText(null);
        try {
            if (kind === "rekey") {
                const newUid = await onConfirmRekey(row);
                onRekeyCompleted?.(row.object_id, newUid);
            } else if (kind === "revoke") {
                const note = reasonMessage.trim() || "User-initiated revoke";
                await onConfirmRevoke(row, reasonCode, note);
            } else {
                await onConfirmDestroy(row);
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
            open
            title={<span className="font-semibold break-all">{title}</span>}
            onCancel={() => {
                if (!submitting) onClose();
            }}
            afterOpenChange={(open) => {
                if (open) cancelBtnRef.current?.focus();
            }}
            footer={
                <div className="flex justify-end gap-2">
                    <Button ref={cancelBtnRef} disabled={submitting} onClick={onClose}>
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
