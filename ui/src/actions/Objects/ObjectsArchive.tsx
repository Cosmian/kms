import { ContainerOutlined, RollbackOutlined } from "@ant-design/icons";
import { Button, Card, Form, Input, Select, Space } from "antd";
import React from "react";
import { useTranslation } from "react-i18next";
import { sendKmipRequest } from "../../utils/utils";
import {
    archive_ttlv_request,
    parse_archive_ttlv_response,
    parse_recover_ttlv_response,
    recover_ttlv_request,
} from "../../wasm/pkg/cosmian_kms_client_wasm";
import { useActionState } from "../../hooks/useActionState";
import LocateButton from "../../components/common/LocateButton";

interface ArchiveFormData {
    objectId?: string;
    tags?: string[];
}

interface ArchiveFormProps {
    /** `archive` sets the Archive Date (the State is unchanged), `recover` deletes it. */
    action: "archive" | "recover";
}

interface ArchiveResponse {
    UniqueIdentifier: string;
}

const WASM = {
    archive: { request: archive_ttlv_request, parse: parse_archive_ttlv_response },
    recover: { request: recover_ttlv_request, parse: parse_recover_ttlv_response },
};

const ArchiveForm: React.FC<ArchiveFormProps> = ({ action }) => {
    const [form] = Form.useForm<ArchiveFormData>();
    const { res, isLoading, responseRef, serverUrl, execute } = useActionState();
    const { t } = useTranslation("actions");

    const onFinish = async (values: ArchiveFormData) => {
        const id = values.objectId ? values.objectId : values.tags?.length ? JSON.stringify(values.tags) : undefined;
        await execute(async () => {
            if (id === undefined) {
                throw new Error(t("objectsArchive.missingIdentifier"));
            }
            let result: ArchiveResponse;
            try {
                const result_str = await sendKmipRequest(WASM[action].request(id), serverUrl);
                result = await WASM[action].parse(result_str);
            } catch (e) {
                throw new Error(t(`objectsArchive.${action}Error`, { error: e instanceof Error ? e.message : String(e) }));
            }
            return t(`objectsArchive.${action}Success`, { objectId: result.UniqueIdentifier });
        });
    };

    const Icon = action === "archive" ? ContainerOutlined : RollbackOutlined;

    return (
        <div className="p-6">
            <div className="flex items-center gap-3 mb-6">
                <Icon className="text-2xl text-blue-600 dark:text-blue-400" />
                <h1 className="text-2xl font-bold">{t(`objectsArchive.${action}Title`)}</h1>
            </div>

            <div className="mb-8 space-y-2">
                <p>{t(`objectsArchive.${action}Intro`)}</p>
                <p>{t("objectsArchive.notAState")}</p>
                <p>{t("objectsArchive.ownerOnly")}</p>
            </div>

            <Form form={form} onFinish={onFinish} layout="vertical">
                <Space direction="vertical" size="middle" style={{ display: "flex" }}>
                    <Card>
                        <h3 className="text-m font-bold mb-4">{t("objectsArchive.identification")}</h3>

                        <Form.Item label={t("objectsArchive.objectIdLabel")} help={t("objectsArchive.objectIdHelp")}>
                            <div className="flex items-center gap-2">
                                {/* No `required` rule: tags are the alternative identifier. */}
                                <Form.Item noStyle name="objectId">
                                    <Input
                                        placeholder={t("objectsArchive.enterObjectId")}
                                        style={{ flex: 1 }}
                                        data-testid="archive-object-id"
                                    />
                                </Form.Item>
                                <LocateButton onSelect={(uid: string) => form.setFieldValue("objectId", uid)} />
                            </div>
                        </Form.Item>

                        <Form.Item name="tags" label={t("common:tags")} help={t("objectsArchive.tagsHelp")}>
                            <Select mode="tags" placeholder={t("common:enterTags")} open={false} data-testid="archive-tags" />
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
                            {t(`objectsArchive.${action}Submit`)}
                        </Button>
                    </Form.Item>
                </Space>
            </Form>
            {res && (
                <div ref={responseRef} data-testid="response-output">
                    <Card title={t(`objectsArchive.${action}ResponseTitle`)}>{res}</Card>
                </div>
            )}
        </div>
    );
};

export default ArchiveForm;
