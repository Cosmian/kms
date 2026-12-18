import { Button, Card, Form, Input, Select, Space, Switch } from "antd";
import React, { useState } from "react";
import { useTranslation } from "react-i18next";
import { ActionResponse } from "./ActionResponse";
import { FormUploadDragger } from "./FormUpload";
import KeyIdInput from "./KeyIdInput";
import { useActionState } from "../../hooks/useActionState";
import { decodeUploadedSignature, sendKmipRequest } from "../../utils/utils";
import { parse_signature_verify_ttlv_response, signature_verify_ttlv_request } from "../../wasm/pkg/cosmian_kms_client_wasm";

interface SignatureVerifyFormData {
    dataFile: Uint8Array;
    dataFileName: string;
    signatureFile: Uint8Array;
    signatureFileName: string;
    keyId?: string;
    tags?: string[];
    digested: boolean;
}

interface SignatureVerifyFormProps {
    i18nPrefix: "rsaVerify" | "ecVerify";
}

export const SignatureVerifyForm: React.FC<SignatureVerifyFormProps> = ({ i18nPrefix }) => {
    const [form] = Form.useForm<SignatureVerifyFormData>();
    const { res, isLoading, responseRef, serverUrl, execute } = useActionState();
    const { t } = useTranslation("actions");
    const [dataBytes, setDataBytes] = useState<Uint8Array | undefined>(undefined);
    const [sigBytes, setSigBytes] = useState<Uint8Array | undefined>(undefined);

    const onFinish = async (values: SignatureVerifyFormData) => {
        const id = values.keyId ? values.keyId : values.tags ? JSON.stringify(values.tags) : undefined;
        await execute(async () => {
            if (id == undefined) {
                throw new Error(t(`${i18nPrefix}.missingKeyId`));
            }
            const dataBuf = dataBytes ?? (values.dataFile ? new Uint8Array(values.dataFile) : undefined);
            const sigBuf = decodeUploadedSignature(sigBytes ?? (values.signatureFile ? new Uint8Array(values.signatureFile) : undefined));
            if (!sigBuf || sigBuf.byteLength === 0) {
                throw new Error(`${t("common:errorPrefix")}${t(`${i18nPrefix}.emptySignature`)}`);
            }
            const request = signature_verify_ttlv_request(id, dataBuf!, sigBuf, undefined, values.digested);
            const result_str = await sendKmipRequest(request, serverUrl);
            if (result_str) {
                const response = await parse_signature_verify_ttlv_response(result_str);
                const respObj = response as Record<string, unknown>;
                const validityRaw = respObj.ValidityIndicator ?? respObj.validity_indicator ?? respObj.validityIndicator;
                const validity = typeof validityRaw === "string" ? validityRaw : String(validityRaw ?? "Unknown");
                return t(`${i18nPrefix}.validity`, { validity });
            }
        });
    };

    return (
        <div className="p-6">
            <h1 className="text-2xl font-bold mb-6">{t(`${i18nPrefix}.title`)}</h1>

            <div className="mb-8 space-y-2">
                <p>{t(`${i18nPrefix}.intro`)}</p>
                <p>{t(`${i18nPrefix}.introKey`)}</p>
            </div>

            <Form form={form} onFinish={onFinish} layout="vertical" initialValues={{ digested: false }}>
                <Space direction="vertical" size="middle" style={{ display: "flex" }}>
                    <Card>
                        <h3 className="text-m font-bold mb-4">{t(`${i18nPrefix}.dataFile`)}</h3>
                        <Form.Item name="dataFileName" style={{ display: "none" }}>
                            <Input />
                        </Form.Item>
                        <Form.Item name="dataFile" rules={[{ required: true, message: t(`${i18nPrefix}.pleaseSelectDataFile`) }]}>
                            <FormUploadDragger
                                beforeUpload={(file) => {
                                    form.setFieldValue("dataFileName", file.name);
                                    void file.arrayBuffer().then((arrayBuffer) => {
                                        const bytes = new Uint8Array(arrayBuffer);
                                        setDataBytes(bytes);
                                        form.setFieldsValue({ dataFile: bytes });
                                    });
                                    return false;
                                }}
                                maxCount={1}
                            >
                                <p className="ant-upload-text">{t(`${i18nPrefix}.uploadDataText`)}</p>
                            </FormUploadDragger>
                        </Form.Item>
                    </Card>
                    <Card>
                        <h3 className="text-m font-bold mb-4">{t(`${i18nPrefix}.signatureFile`)}</h3>
                        <Form.Item name="signatureFileName" style={{ display: "none" }}>
                            <Input />
                        </Form.Item>
                        <Form.Item name="signatureFile" rules={[{ required: true, message: t(`${i18nPrefix}.pleaseSelectSignatureFile`) }]}>
                            <FormUploadDragger
                                beforeUpload={(file) => {
                                    form.setFieldValue("signatureFileName", file.name);
                                    void file.arrayBuffer().then((arrayBuffer) => {
                                        const bytes = new Uint8Array(arrayBuffer);
                                        setSigBytes(bytes);
                                        form.setFieldsValue({ signatureFile: bytes });
                                    });
                                    return false;
                                }}
                                maxCount={1}
                            >
                                <p className="ant-upload-text">{t(`${i18nPrefix}.uploadSignatureText`)}</p>
                            </FormUploadDragger>
                        </Form.Item>
                    </Card>
                    <Card>
                        <h3 className="text-m font-bold mb-4">{t(`${i18nPrefix}.keyIdentification`)}</h3>
                        <KeyIdInput
                            form={form}
                            fieldName="keyId"
                            label={t("common:keyId")}
                            help={t(`${i18nPrefix}.keyIdHelp`)}
                            placeholder={t("common:enterKeyId")}
                            objectType="PublicKey"
                        />
                        <Form.Item name="tags" label={t("common:tags")} help={t(`${i18nPrefix}.tagsHelp`)}>
                            <Select mode="tags" placeholder={t("common:enterTags")} open={false} />
                        </Form.Item>
                    </Card>
                    <Card>
                        <Form.Item name="digested" label={t(`${i18nPrefix}.dataIsDigested`)} valuePropName="checked">
                            <Switch />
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
                            {t(`${i18nPrefix}.submit`)}
                        </Button>
                    </Form.Item>
                </Space>
            </Form>
            <ActionResponse res={res} responseRef={responseRef} title={t(`${i18nPrefix}.responseTitle`)} />
        </div>
    );
};
