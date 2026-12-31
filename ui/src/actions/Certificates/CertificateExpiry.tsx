import { Button, Card, Form, Input, InputNumber, Table, Tag } from "antd";
import React, { useState } from "react";
import { useTranslation } from "react-i18next";
import { ActionResponse } from "../../components/common/ActionResponse";
import { useActionState } from "../../hooks/useActionState";
import { getNoTTLVRequest } from "../../utils/utils";

interface CertificateExpiry {
    uid: string;
    subject: string;
    expiry: string;
    days_remaining: number;
    issuer_uid?: string;
    state: string;
}

interface CertificatePage {
    total: number;
    certificates: CertificateExpiry[];
}

interface FormData {
    days: number;
    issuer?: string;
    subject_contains?: string;
}

const DAY_MS = 86_400_000;

/** Red up to a week (expired included), orange up to a month, yellow beyond. */
const expiryColor = (days: number): string => (days <= 7 ? "red" : days <= 30 ? "orange" : "gold");

/** Certificates by expiry window, soonest first (`GET /certificates`). */
const CertificateExpiryForm: React.FC = () => {
    const [form] = Form.useForm<FormData>();
    const { res, isLoading, responseRef, serverUrl, execute } = useActionState();
    const [page, setPage] = useState<CertificatePage>({ total: 0, certificates: [] });
    const [current, setCurrent] = useState(1);
    const [pageSize, setPageSize] = useState(50);
    // filters of the last search: paging must not pick up edited, unsubmitted form fields
    const [filters, setFilters] = useState(new URLSearchParams());
    const { t } = useTranslation("actions");

    const load = async (searched: URLSearchParams, requested: number, size: number) => {
        const query = new URLSearchParams(searched);
        query.set("page", String(requested));
        query.set("page_size", String(size));
        await execute(async () => {
            setPage(await getNoTTLVRequest(`/certificates?${query.toString()}`, serverUrl));
            setFilters(searched);
            setCurrent(requested);
            setPageSize(size);
            return undefined;
        });
    };

    const search = (values: FormData) => {
        const searched = new URLSearchParams({
            expiring_before: new Date(Date.now() + (values.days ?? 30) * DAY_MS).toISOString(),
        });
        if (values.issuer) searched.set("issuer", values.issuer);
        if (values.subject_contains) searched.set("subject_contains", values.subject_contains);
        return load(searched, 1, pageSize);
    };

    return (
        <div className="p-6">
            <h1 className="text-2xl font-bold mb-6">{t("certificateExpiry.title")}</h1>
            <div className="mb-8 space-y-2">
                <p>{t("certificateExpiry.intro")}</p>
            </div>

            <Card title={t("certificateExpiry.filters")} className="mb-4">
                <Form form={form} layout="vertical" initialValues={{ days: 30 }} onFinish={search}>
                    <Form.Item name="days" label={t("certificateExpiry.days")} help={t("certificateExpiry.daysHelp")}>
                        <InputNumber min={1} max={3650} data-testid="expiry-days" />
                    </Form.Item>
                    <Form.Item name="issuer" label={t("certificateExpiry.issuer")}>
                        <Input />
                    </Form.Item>
                    <Form.Item name="subject_contains" label={t("certificateExpiry.subjectContains")}>
                        <Input />
                    </Form.Item>
                    <Button type="primary" htmlType="submit" loading={isLoading} className="bg-primary" data-testid="submit-btn">
                        {t("certificateExpiry.list")}
                    </Button>
                </Form>
            </Card>

            <Card title={t("certificateExpiry.results", { total: page.total })}>
                <Table
                    data-testid="expiry-table"
                    dataSource={page.certificates}
                    rowKey="uid"
                    loading={isLoading}
                    size="small"
                    scroll={{ x: "max-content" }}
                    pagination={{
                        total: page.total,
                        current,
                        pageSize,
                        showSizeChanger: true,
                        responsive: true,
                        onChange: (current, size) => load(filters, current, size),
                    }}
                    columns={[
                        { title: t("certificateExpiry.colUid"), dataIndex: "uid" },
                        { title: t("certificateExpiry.colSubject"), dataIndex: "subject" },
                        {
                            title: t("certificateExpiry.colExpiry"),
                            dataIndex: "expiry",
                            render: (v: string) => new Date(v).toLocaleString(),
                        },
                        {
                            title: t("certificateExpiry.colDays"),
                            dataIndex: "days_remaining",
                            render: (days: number) => <Tag color={expiryColor(days)}>{days}</Tag>,
                        },
                        { title: t("certificateExpiry.colIssuer"), dataIndex: "issuer_uid" },
                        { title: t("certificateExpiry.colState"), dataIndex: "state" },
                    ]}
                />
            </Card>

            <ActionResponse res={res} responseRef={responseRef} title={t("certificateExpiry.responseTitle")} />
        </div>
    );
};

export default CertificateExpiryForm;
