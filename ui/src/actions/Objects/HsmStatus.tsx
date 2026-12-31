import { CopyOutlined } from "@ant-design/icons";
import { Alert, Badge, Button, Card, Space, Table, Tag, Tooltip, message } from "antd";
import type { TFunction } from "i18next";
import React, { useCallback, useEffect, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import { useOutletContext } from "react-router-dom";
import type { LayoutOutletContext } from "../../components/layout/NonFipsRoute";
import { useAuth } from "../../contexts/useAuth";
import { describeHsmReload, type HsmReloadChanges, uncheckedPins } from "../../utils/hsmReload";
import { getNoTTLVRequest, postNoTTLVRequest } from "../../utils/utils";

interface HsmSlotStatus {
    slot_id: number;
    accessible: boolean;
}

interface HsmInstanceStatus {
    prefix: string;
    model: string;
    slots: HsmSlotStatus[];
}

const makeSlotColumns = (prefix: string, t: TFunction, onCopySuccess: (msg: string) => void) => [
    {
        title: t("hsmStatus.colSlotId"),
        dataIndex: "slot_id",
        key: "slot_id",
    },
    {
        title: t("hsmStatus.colKeyPrefix"),
        key: "key_prefix",
        render: (_: unknown, record: HsmSlotStatus) => {
            const uid = `${prefix}::${record.slot_id}::`;
            return (
                <Tooltip title={t("hsmStatus.copyTooltip")}>
                    <span className="font-mono text-xs">{uid}</span>
                    <Button
                        type="text"
                        size="small"
                        icon={<CopyOutlined />}
                        onClick={() => {
                            void navigator.clipboard.writeText(uid).then(() => {
                                onCopySuccess(t("hsmStatus.copied", { uid }));
                            });
                        }}
                    />
                </Tooltip>
            );
        },
    },
    {
        title: t("hsmStatus.colAccessible"),
        dataIndex: "accessible",
        key: "accessible",
        render: (accessible: boolean) =>
            accessible ? (
                <Badge status="success" text={t("hsmStatus.accessibleYes")} />
            ) : (
                <Badge status="error" text={t("hsmStatus.accessibleNo")} />
            ),
    },
];

const HsmStatus: React.FC = () => {
    const [isLoading, setIsLoading] = useState(false);
    const [instances, setInstances] = useState<HsmInstanceStatus[]>([]);
    const [error, setError] = useState<string | undefined>(undefined);
    const [isReloading, setIsReloading] = useState(false);
    const [reloadResult, setReloadResult] = useState<{ type: "success" | "warning" | "error"; text: string } | undefined>(undefined);
    const { t } = useTranslation("actions");
    const { serverUrl } = useAuth();
    const [messageApi, messageContextHolder] = message.useMessage();
    // Only an active Crypto Officer may reload; the server enforces it, the button is hidden from other users.
    const canReload = useOutletContext<LayoutOutletContext>().features?.crypto_officer !== false;

    const fetchHsmStatus = useCallback(async () => {
        setIsLoading(true);
        setError(undefined);
        setInstances([]);
        try {
            const response = (await getNoTTLVRequest("/hsm/status", serverUrl)) as HsmInstanceStatus[];
            setInstances(response);
        } catch (e) {
            setError(t("hsmStatus.errorFetching", { error: String(e) }));
            console.error("Error fetching HSM status:", e);
        } finally {
            setIsLoading(false);
        }
    }, [serverUrl, t]);

    useEffect(() => {
        fetchHsmStatus();
    }, [fetchHsmStatus]);

    // The server controls the error text, and i18n does not escape values: it is rendered only as React text.
    const reloadConfiguration = async () => {
        setIsReloading(true);
        setReloadResult(undefined);
        try {
            const changes = (await postNoTTLVRequest("/hsm/reload", {}, serverUrl)) as HsmReloadChanges;
            setReloadResult({ type: uncheckedPins(changes) ? "warning" : "success", text: describeHsmReload(changes, t) });
            await fetchHsmStatus();
        } catch (e) {
            setReloadResult({ type: "error", text: t("hsmStatus.reloadError", { error: e instanceof Error ? e.message : String(e) }) });
        } finally {
            setIsReloading(false);
        }
    };

    return (
        <div className="p-6">
            {messageContextHolder}
            <div className="flex flex-wrap justify-between items-center gap-2 mb-6">
                <h1 className="text-2xl font-bold">{t("hsmStatus.title")}</h1>
                <Space wrap>
                    {canReload && (
                        <Button onClick={reloadConfiguration} loading={isReloading} data-testid="hsm-reload-btn">
                            {t("hsmStatus.reload")}
                        </Button>
                    )}
                    <Button
                        type="primary"
                        onClick={fetchHsmStatus}
                        loading={isLoading}
                        data-testid="submit-btn"
                        className="bg-black-500 hover:bg-blue-700 border-0"
                    >
                        {t("hsmStatus.refresh")}
                    </Button>
                </Space>
            </div>

            {reloadResult && (
                <Alert className="mb-4" type={reloadResult.type} showIcon data-testid="hsm-reload-result" message={reloadResult.text} />
            )}

            <div className="mb-8 space-y-2">
                <p>{t("hsmStatus.intro")}</p>
                <p>
                    <Trans ns="actions" i18nKey="hsmStatus.intro2" components={{ code: <code /> }} />
                </p>
                {canReload && <p>{t("hsmStatus.reloadIntro")}</p>}
            </div>

            {instances.length === 0 && !isLoading && !error && (
                <Card data-testid="response-output">
                    <p className="text-gray-500 dark:text-gray-400">{t("hsmStatus.noInstances")}</p>
                </Card>
            )}

            <Space direction="vertical" size="middle" style={{ display: "flex" }}>
                {instances.map((inst) => (
                    <Card
                        key={inst.prefix}
                        title={
                            <span>
                                <Tag color="blue">{inst.prefix}</Tag>
                                {inst.model}
                            </span>
                        }
                        data-testid="response-output"
                    >
                        <Table<HsmSlotStatus>
                            dataSource={inst.slots}
                            columns={makeSlotColumns(inst.prefix, t, (msg) => void messageApi.success(msg))}
                            rowKey="slot_id"
                            pagination={false}
                            size="small"
                            scroll={{ x: "max-content" }}
                            locale={{ emptyText: t("hsmStatus.noSlots") }}
                        />
                    </Card>
                ))}
            </Space>

            {error && (
                <Card title={t("hsmStatus.errorCard")} className="mt-4">
                    <p className="text-red-500 dark:text-red-400" data-testid="response-output">
                        {error}
                    </p>
                </Card>
            )}
        </div>
    );
};

export default HsmStatus;
