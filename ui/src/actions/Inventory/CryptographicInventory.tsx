import { Alert, Button, Card, Col, Input, Row, Select, Space, Statistic, Table, Tag } from "antd";
import React, { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { useAuth } from "../../contexts/useAuth";
import {
    assetProperty,
    assetSafety,
    cbomAssets,
    countBySafety,
    fetchCbom,
    type CbomComponent,
    type CbomDocument,
    type QuantumSafety,
} from "../../utils/cbom";
import { downloadFile } from "../../utils/utils";

const STATES = ["PreActive", "Active", "Deactivated", "Compromised", "Destroyed", "Destroyed_Compromised"];
const SAFETY_COLORS: Record<QuantumSafety, string> = { vulnerable: "red", "at-risk": "orange", safe: "green", unknown: "default" };

// The server controls every string rendered below (names, tags, subjects): render them only as React
// text, never as markup.
const CryptographicInventory: React.FC = () => {
    const { t } = useTranslation("actions");
    const { serverUrl } = useAuth();
    const [isLoading, setIsLoading] = useState(false);
    const [document, setDocument] = useState<CbomDocument | undefined>(undefined);
    const [error, setError] = useState<string | undefined>(undefined);
    const [owner, setOwner] = useState("");
    const [tags, setTags] = useState("");
    const [state, setState] = useState<string | undefined>(undefined);

    const load = useCallback(async () => {
        setIsLoading(true);
        setError(undefined);
        try {
            setDocument(await fetchCbom(serverUrl, { owner: owner.trim(), tags: tags.trim(), state }));
        } catch (e) {
            setDocument(undefined);
            setError(t("inventory.errorLoading", { error: String(e) }));
        } finally {
            setIsLoading(false);
        }
    }, [serverUrl, owner, tags, state, t]);

    useEffect(() => {
        void load();
        // Loaded on mount only: the filters are applied with the Refresh button.
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, []);

    const counts = document ? countBySafety(document) : undefined;
    const assets = document ? cbomAssets(document) : [];

    const columns = [
        { title: t("inventory.colName"), dataIndex: "name", key: "name" },
        { title: t("inventory.colType"), key: "type", render: (a: CbomComponent) => assetProperty(a, "cosmian:object-type") },
        {
            title: t("inventory.colAlgorithm"),
            key: "algorithm",
            render: (a: CbomComponent) => assetProperty(a, "cosmian:algorithm"),
        },
        { title: t("inventory.colState"), key: "state", render: (a: CbomComponent) => assetProperty(a, "cosmian:state") },
        {
            title: t("inventory.colQuantum"),
            key: "quantum",
            render: (a: CbomComponent) => {
                const safety = assetSafety(a);
                return <Tag color={SAFETY_COLORS[safety]}>{t(`inventory.safety.${safety}`)}</Tag>;
            },
        },
        {
            title: t("inventory.colTags"),
            key: "tags",
            render: (a: CbomComponent) =>
                (a.properties ?? []).filter((p) => p.name === "cosmian:tag").map((p) => <Tag key={p.value}>{p.value}</Tag>),
        },
        {
            title: t("inventory.colHsm"),
            key: "hsm",
            render: (a: CbomComponent) => (assetProperty(a, "cosmian:hsm-resident") === "true" ? t("inventory.yes") : t("inventory.no")),
        },
    ];

    return (
        <div className="p-6">
            <div className="flex flex-wrap justify-between items-center gap-2 mb-6">
                <h1 className="text-2xl font-bold">{t("inventory.title")}</h1>
                <Space wrap>
                    <Button
                        onClick={() => document && downloadFile(JSON.stringify(document, null, 2), "cbom.cdx.json", "application/json")}
                        disabled={!document}
                        data-testid="inventory-download"
                    >
                        {t("inventory.download")}
                    </Button>
                    <Button type="primary" onClick={load} loading={isLoading} data-testid="submit-btn">
                        {t("inventory.refresh")}
                    </Button>
                </Space>
            </div>
            <div className="mb-6 space-y-2">
                <p>{t("inventory.intro")}</p>
            </div>
            <Space direction="vertical" size="middle" style={{ display: "flex" }}>
                <Card>
                    <div className="flex flex-wrap items-center gap-2">
                        <Input
                            data-testid="inventory-owner"
                            placeholder={t("inventory.filterOwner")}
                            value={owner}
                            onChange={(e) => setOwner(e.target.value)}
                            className="w-full sm:w-60 max-w-full"
                        />
                        <Input
                            data-testid="inventory-tags"
                            placeholder={t("inventory.filterTags")}
                            value={tags}
                            onChange={(e) => setTags(e.target.value)}
                            className="w-full sm:w-60 max-w-full"
                        />
                        <Select
                            allowClear
                            data-testid="inventory-state"
                            placeholder={t("inventory.filterState")}
                            value={state}
                            onChange={setState}
                            options={STATES.map((s) => ({ value: s, label: s }))}
                            className="w-full sm:w-52 max-w-full"
                        />
                    </div>
                </Card>
                {error && <Alert type="error" showIcon message={error} data-testid="inventory-error" />}
                {counts && (
                    <Row gutter={[12, 12]}>
                        <Col xs={12} sm={8} md={6} data-testid="inventory-count-total">
                            <Statistic title={t("inventory.countTotal")} value={assets.length} />
                        </Col>
                        {(["vulnerable", "at-risk", "safe", "unknown"] as const).map((safety) => (
                            <Col xs={12} sm={8} md={4} key={safety} data-testid={`inventory-count-${safety}`}>
                                <Statistic title={t(`inventory.safety.${safety}`)} value={counts[safety]} />
                            </Col>
                        ))}
                    </Row>
                )}
                <Card>
                    <Table
                        dataSource={assets}
                        columns={columns}
                        rowKey="bom-ref"
                        loading={isLoading}
                        scroll={{ x: "max-content" }}
                        pagination={{
                            defaultPageSize: 50,
                            showSizeChanger: true,
                            responsive: true,
                            pageSizeOptions: [50, 100, 500, 1000],
                        }}
                        className="border rounded"
                    />
                </Card>
            </Space>
        </div>
    );
};

export default CryptographicInventory;
