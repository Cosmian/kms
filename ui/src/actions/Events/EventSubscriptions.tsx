import { Button, Card, Form, Input, Popconfirm, Select, Space, Table } from "antd";
import React, { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { ActionResponse } from "../../components/common/ActionResponse";
import { useActionState } from "../../hooks/useActionState";
import { deleteNoTTLVRequest, getNoTTLVRequest, postNoTTLVRequest } from "../../utils/utils";

const EVENT_TYPES = ["created", "activated", "rotated", "revoked", "destroyed", "expiring"];

interface Subscription {
    id: string;
    owner: string;
    created_at: number;
    url: string;
    event_types: string[];
    object_types: string[];
    tags: string[];
}

interface DeadLetter {
    id: string;
    subscription_id: string;
    event: { type?: string; subject?: string };
    attempts: number;
    last_error: string;
    failed_at: number;
}

interface FormData {
    url: string;
    event_types: string[];
    object_types: string[];
    tags: string[];
}

const formatTime = (unixSeconds: number): string => new Date(unixSeconds * 1000).toLocaleString();

/** Manage the key lifecycle event webhooks and the undelivered events (Crypto Officers only). */
const EventSubscriptions: React.FC = () => {
    const [form] = Form.useForm<FormData>();
    const { res, isLoading, responseRef, serverUrl, execute } = useActionState();
    const [subscriptions, setSubscriptions] = useState<Subscription[]>([]);
    const [deadLetters, setDeadLetters] = useState<DeadLetter[]>([]);
    const { t } = useTranslation("actions");

    const refresh = useCallback(async () => {
        await execute(async () => {
            setSubscriptions(await getNoTTLVRequest("/events/subscriptions", serverUrl));
            setDeadLetters(await getNoTTLVRequest("/events/dead_letters", serverUrl));
            return undefined;
        });
    }, [execute, serverUrl]);

    useEffect(() => {
        refresh();
    }, [refresh]);

    const onFinish = async (values: FormData) => {
        await execute(async () => {
            const created = await postNoTTLVRequest("/events/subscriptions", values, serverUrl);
            form.resetFields();
            setSubscriptions(await getNoTTLVRequest("/events/subscriptions", serverUrl));
            return t("events.created", { id: created.id, secret: created.signing_secret });
        });
    };

    const remove = async (path: string) => {
        await execute(async () => {
            const response = await deleteNoTTLVRequest(path, serverUrl);
            setSubscriptions(await getNoTTLVRequest("/events/subscriptions", serverUrl));
            setDeadLetters(await getNoTTLVRequest("/events/dead_letters", serverUrl));
            return response.success;
        });
    };

    const deleteButton = (path: string) => (
        <Popconfirm title={t("events.confirmDelete")} onConfirm={() => remove(path)}>
            <Button danger size="small" data-testid="events-delete">
                {t("events.delete")}
            </Button>
        </Popconfirm>
    );

    return (
        <div className="p-6">
            <h1 className="text-2xl font-bold mb-6">{t("events.title")}</h1>
            <div className="mb-8 space-y-2">
                <p>{t("events.intro")}</p>
                <p>{t("events.crypto_officer_only")}</p>
            </div>

            <Space direction="vertical" size="middle" style={{ display: "flex" }}>
                <Card title={t("events.subscribe")}>
                    <Form form={form} onFinish={onFinish} layout="vertical" initialValues={{ event_types: [], object_types: [], tags: [] }}>
                        <Form.Item
                            name="url"
                            label={t("events.url")}
                            rules={[{ required: true, message: t("events.pleaseEnterUrl") }]}
                            help={t("events.urlHelp")}
                        >
                            <Input placeholder="https://events.example.com/kms" data-testid="events-url" />
                        </Form.Item>
                        <Form.Item name="event_types" label={t("events.eventTypes")} help={t("events.eventTypesHelp")}>
                            <Select
                                mode="multiple"
                                options={EVENT_TYPES.map((v) => ({ value: v, label: v }))}
                                data-testid="events-event-types"
                            />
                        </Form.Item>
                        <Form.Item name="object_types" label={t("events.objectTypes")} help={t("events.objectTypesHelp")}>
                            <Select mode="tags" tokenSeparators={[","]} data-testid="events-object-types" />
                        </Form.Item>
                        <Form.Item name="tags" label={t("events.tags")} help={t("events.tagsHelp")}>
                            <Select mode="tags" tokenSeparators={[","]} data-testid="events-tags" />
                        </Form.Item>
                        <Button type="primary" htmlType="submit" loading={isLoading} className="bg-primary" data-testid="events-submit">
                            {t("events.subscribe")}
                        </Button>
                    </Form>
                </Card>

                <Card
                    title={t("events.subscriptions")}
                    extra={
                        <Button onClick={refresh} data-testid="events-refresh">
                            {t("events.refresh")}
                        </Button>
                    }
                >
                    <Table
                        data-testid="events-subscriptions"
                        dataSource={subscriptions}
                        rowKey="id"
                        loading={isLoading}
                        size="small"
                        columns={[
                            { title: t("events.colId"), dataIndex: "id" },
                            { title: t("events.url"), dataIndex: "url" },
                            {
                                title: t("events.eventTypes"),
                                dataIndex: "event_types",
                                render: (v: string[]) => v.join(", ") || t("events.all"),
                            },
                            {
                                title: t("events.objectTypes"),
                                dataIndex: "object_types",
                                render: (v: string[]) => v.join(", ") || t("events.all"),
                            },
                            { title: t("events.tags"), dataIndex: "tags", render: (v: string[]) => v.join(", ") },
                            { title: t("events.colOwner"), dataIndex: "owner" },
                            {
                                title: "",
                                key: "actions",
                                render: (_: unknown, row: Subscription) => deleteButton(`/events/subscriptions/${row.id}`),
                            },
                        ]}
                    />
                </Card>

                <Card title={t("events.deadLetters")}>
                    <p className="mb-4">{t("events.deadLettersHelp")}</p>
                    <Table
                        data-testid="events-dead-letters"
                        dataSource={deadLetters}
                        rowKey="id"
                        loading={isLoading}
                        size="small"
                        columns={[
                            { title: t("events.colFailedAt"), dataIndex: "failed_at", render: formatTime },
                            { title: t("events.colSubscription"), dataIndex: "subscription_id" },
                            {
                                title: t("events.colEvent"),
                                dataIndex: "event",
                                render: (e: DeadLetter["event"]) => `${e.type ?? ""} ${e.subject ?? ""}`,
                            },
                            { title: t("events.colAttempts"), dataIndex: "attempts" },
                            { title: t("events.colError"), dataIndex: "last_error" },
                            {
                                title: "",
                                key: "actions",
                                render: (_: unknown, row: DeadLetter) => deleteButton(`/events/dead_letters/${row.id}`),
                            },
                        ]}
                    />
                </Card>
            </Space>

            <ActionResponse res={res} responseRef={responseRef} title={t("events.responseTitle")} />
        </div>
    );
};

export default EventSubscriptions;
