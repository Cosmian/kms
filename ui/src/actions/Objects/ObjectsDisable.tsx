import { PauseCircleOutlined, PlayCircleOutlined } from "@ant-design/icons";
import { Button, Card, Form, Input, Select, Space } from "antd";
import React from "react";
import { useTranslation } from "react-i18next";
import { postNoTTLVRequest } from "../../utils/utils";
import { useActionState } from "../../hooks/useActionState";
import LocateButton from "../../components/common/LocateButton";

interface DisableFormData {
    objectId?: string;
    tags?: string[];
}

interface DisableFormProps {
    /** `disable` freezes the key (reversible kill-switch), `enable` undoes it. */
    action: "disable" | "enable";
}

const DisableForm: React.FC<DisableFormProps> = ({ action }) => {
    const [form] = Form.useForm<DisableFormData>();
    const { res, isLoading, responseRef, serverUrl, execute } = useActionState();
    const { t } = useTranslation("actions");

    const onFinish = async (values: DisableFormData) => {
        await execute(async () => {
            const request = values.objectId
                ? { unique_identifier: values.objectId }
                : values.tags?.length
                  ? { tags: values.tags }
                  : undefined;
            if (request === undefined) {
                throw new Error(t("objectsDisable.missingIdentifier"));
            }
            const response: { unique_identifiers: string[] } = await postNoTTLVRequest(`/keys/${action}`, request, serverUrl);
            return t(`objectsDisable.${action}Success`, {
                count: response.unique_identifiers.length,
                ids: response.unique_identifiers.join(", "),
            });
        });
    };

    const Icon = action === "disable" ? PauseCircleOutlined : PlayCircleOutlined;

    return (
        <div className="p-6">
            <div className="flex items-center gap-3 mb-6">
                <Icon className="text-2xl text-orange-600 dark:text-orange-400" />
                <h1 className="text-2xl font-bold">{t(`objectsDisable.${action}Title`)}</h1>
            </div>

            <div className="mb-8 space-y-2">
                <p>{t(`objectsDisable.${action}Intro`)}</p>
                <p>{t("objectsDisable.officerOnly")}</p>
            </div>

            <Form form={form} onFinish={onFinish} layout="vertical">
                <Space direction="vertical" size="middle" style={{ display: "flex" }}>
                    <Card>
                        <h3 className="text-m font-bold mb-4">{t("objectsDisable.identification")}</h3>

                        <Form.Item label={t("objectsDisable.objectIdLabel")} help={t("objectsDisable.objectIdHelp")}>
                            <div className="flex items-center gap-2">
                                {/* No `required` rule: tags are the alternative identifier. */}
                                <Form.Item noStyle name="objectId">
                                    <Input
                                        placeholder={t("objectsDisable.enterObjectId")}
                                        style={{ flex: 1 }}
                                        data-testid="disable-object-id"
                                    />
                                </Form.Item>
                                <LocateButton onSelect={(uid: string) => form.setFieldValue("objectId", uid)} />
                            </div>
                        </Form.Item>

                        <Form.Item name="tags" label={t("common:tags")} help={t("objectsDisable.tagsHelp")}>
                            <Select mode="tags" placeholder={t("common:enterTags")} open={false} data-testid="disable-tags" />
                        </Form.Item>
                    </Card>
                    <Form.Item>
                        <Button
                            type="primary"
                            htmlType="submit"
                            loading={isLoading}
                            disabled={isLoading}
                            className="w-full text-white font-medium"
                            data-testid="submit-btn"
                        >
                            {t(`objectsDisable.${action}Submit`)}
                        </Button>
                    </Form.Item>
                </Space>
            </Form>
            {res && (
                <div ref={responseRef} data-testid="response-output">
                    <Card title={t(`objectsDisable.${action}ResponseTitle`)}>{res}</Card>
                </div>
            )}
        </div>
    );
};

export default DisableForm;
