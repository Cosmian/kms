import { Button, Card, Form, Input, Space } from "antd";
import React from "react";
import { useTranslation } from "react-i18next";
import { FormUploadDragger } from "../../components/common/FormUpload";
import { downloadFile } from "../../utils/utils";
import { TimestampReplyError, requestTimestamp } from "../../utils/timestamp";
import { useActionState } from "../../hooks/useActionState";
import { ActionResponse } from "../../components/common/ActionResponse";

interface CertificateTimestampFormData {
    inputFile: Uint8Array;
    fileName: string;
    outputFile?: string;
}

const CertificateTimestampForm: React.FC = () => {
    const [form] = Form.useForm<CertificateTimestampFormData>();
    const { res, isLoading, responseRef, serverUrl, execute } = useActionState();
    const { t } = useTranslation("actions");

    const onFinish = async (values: CertificateTimestampFormData) => {
        await execute(async () => {
            let reply: Uint8Array;
            try {
                reply = await requestTimestamp(values.inputFile, serverUrl);
            } catch (e) {
                if (!(e instanceof TimestampReplyError)) throw e;
                throw new Error(
                    e.status === undefined
                        ? t("certificateTimestamp.invalidReply")
                        : t("certificateTimestamp.refused", { status: String(e.status) }),
                );
            }
            const filename = values.outputFile || `${values.fileName}.tsr`;
            downloadFile(reply, filename, "application/timestamp-reply");
            return t("certificateTimestamp.success", { filename });
        });
    };

    return (
        <div className="p-6">
            <h1 className="text-2xl font-bold mb-6">{t("certificateTimestamp.title")}</h1>

            <div className="mb-8 space-y-2">
                <p>{t("certificateTimestamp.intro")}</p>
                <p className="text-sm text-yellow-600 dark:text-yellow-400">{t("certificateTimestamp.note")}</p>
            </div>

            <Form form={form} onFinish={onFinish} layout="vertical" className="space-y-6">
                <Space direction="vertical" size="middle" style={{ display: "flex" }}>
                    <Card>
                        <h3 className="text-m font-bold mb-4">{t("certificateTimestamp.inputFile")}</h3>

                        <Form.Item name="fileName" style={{ display: "none" }}>
                            <Input />
                        </Form.Item>

                        <Form.Item name="inputFile" rules={[{ required: true, message: t("certificateTimestamp.pleaseSelectFile") }]}>
                            <FormUploadDragger
                                beforeUpload={(file) => {
                                    form.setFieldValue("fileName", file.name);
                                    const reader = new FileReader();
                                    reader.onload = (e) => {
                                        const arrayBuffer = e.target?.result;
                                        if (arrayBuffer && arrayBuffer instanceof ArrayBuffer) {
                                            form.setFieldsValue({ inputFile: new Uint8Array(arrayBuffer) });
                                        }
                                    };
                                    reader.readAsArrayBuffer(file);
                                    return false;
                                }}
                                maxCount={1}
                                data-testid="timestamp-input-file"
                            >
                                <p className="ant-upload-text">{t("certificateTimestamp.uploadText")}</p>
                            </FormUploadDragger>
                        </Form.Item>

                        <Form.Item
                            name="outputFile"
                            label={t("certificateTimestamp.outputFile")}
                            help={t("certificateTimestamp.outputFileHelp")}
                        >
                            <Input placeholder={t("certificateTimestamp.enterOutputFile")} data-testid="timestamp-output-file" />
                        </Form.Item>
                    </Card>

                    <Form.Item>
                        <Button
                            type="primary"
                            htmlType="submit"
                            loading={isLoading}
                            className="w-full text-white font-medium"
                            data-testid="submit-btn"
                        >
                            {t("certificateTimestamp.submit")}
                        </Button>
                    </Form.Item>
                </Space>
            </Form>
            <ActionResponse res={res} responseRef={responseRef} title={t("certificateTimestamp.responseTitle")} />
        </div>
    );
};

export default CertificateTimestampForm;
