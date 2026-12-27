import { Button, Card, Form, Input, Select, Space } from "antd";
import React from "react";
import { useTranslation } from "react-i18next";
import { FormUploadDragger } from "../../components/common/FormUpload";
import { downloadFile, sendKmipRequest } from "../../utils/utils";
import { unpackKemEncapsulation } from "../../utils/kem";
import { kemDemEncrypt } from "../../utils/kemDem";
import { encrypt_ec_ttlv_request, parse_encrypt_ttlv_response } from "../../wasm/pkg";
import { useActionState } from "../../hooks/useActionState";
import { ActionResponse } from "../../components/common/ActionResponse";
import KeyIdInput from "../../components/common/KeyIdInput";

interface PqcEncryptFormData {
    inputFile: Uint8Array;
    fileName: string;
    keyId?: string;
    tags?: string[];
}

const PqcEncryptForm: React.FC = () => {
    const [form] = Form.useForm<PqcEncryptFormData>();
    const { res, isLoading, responseRef, serverUrl, execute } = useActionState();
    const { t } = useTranslation("actions");

    const onFinish = async (values: PqcEncryptFormData) => {
        const id = values.keyId ? values.keyId : values.tags ? JSON.stringify(values.tags) : undefined;
        await execute(async () => {
            if (id == undefined) {
                throw new Error(t("pqcEncrypt.missingKeyId"));
            }
            // An empty plaintext asks a KEM key for (shared secret, encapsulation)
            const request = encrypt_ec_ttlv_request(id, new Uint8Array());
            const result_str = await sendKmipRequest(request, serverUrl);
            if (result_str) {
                const response = await parse_encrypt_ttlv_response(result_str);
                const data = (response as Record<string, unknown>).Data as Uint8Array | number[] | undefined;
                let encrypted: Uint8Array;
                try {
                    if (!data) {
                        throw new Error("no data");
                    }
                    const kem = unpackKemEncapsulation(data);
                    try {
                        // also refuses a secret too short to come from a KEM key
                        encrypted = await kemDemEncrypt(kem, values.inputFile);
                    } finally {
                        // best effort: afterwards the secret only lives in a non-extractable CryptoKey
                        kem.sharedSecret.fill(0);
                        data.fill(0);
                    }
                } catch {
                    throw new Error(t("pqcEncrypt.invalidResponse"));
                }
                downloadFile(encrypted, `${values.fileName}.enc`, "application/octet-stream");
                return t("pqcEncrypt.success");
            }
        });
    };

    return (
        <div className="p-6">
            <h1 className="text-2xl font-bold mb-6">{t("pqcEncrypt.title")}</h1>

            <div className="mb-8 space-y-2">
                <p>{t("pqcEncrypt.intro")}</p>
                <p>{t("pqcEncrypt.introFormat")}</p>
                <p className="text-sm text-yellow-600 dark:text-yellow-400">{t("pqcEncrypt.note")}</p>
            </div>

            <Form form={form} onFinish={onFinish} layout="vertical">
                <Space direction="vertical" size="middle" style={{ display: "flex" }}>
                    <Card>
                        <h3 className="text-m font-bold mb-4">{t("pqcEncrypt.inputFile")}</h3>
                        <Form.Item name="fileName" style={{ display: "none" }}>
                            <Input />
                        </Form.Item>
                        <Form.Item name="inputFile" rules={[{ required: true, message: t("pqcEncrypt.pleaseSelectFile") }]}>
                            <FormUploadDragger
                                beforeUpload={(file) => {
                                    form.setFieldValue("fileName", file.name);
                                    void file.arrayBuffer().then((arrayBuffer) => {
                                        form.setFieldsValue({ inputFile: new Uint8Array(arrayBuffer) });
                                    });
                                    return false;
                                }}
                                maxCount={1}
                            >
                                <p className="ant-upload-text">{t("pqcEncrypt.uploadText")}</p>
                            </FormUploadDragger>
                        </Form.Item>
                    </Card>
                    <Card>
                        <h3 className="text-m font-bold mb-4">{t("pqcEncrypt.keyIdentification")}</h3>
                        <KeyIdInput
                            form={form}
                            fieldName="keyId"
                            label={t("pqcEncrypt.publicKeyId")}
                            help={t("pqcEncrypt.publicKeyIdHelp")}
                            placeholder={t("pqcEncrypt.enterPublicKeyId")}
                            objectType="PublicKey"
                            data-testid="pqc-encrypt-key-id"
                        />

                        <Form.Item name="tags" label={t("common:tags")} help={t("pqcEncrypt.tagsHelp")} data-testid="pqc-encrypt-tags">
                            <Select mode="tags" placeholder={t("common:enterTags")} open={false} />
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
                            {t("pqcEncrypt.submit")}
                        </Button>
                    </Form.Item>
                </Space>
            </Form>
            <ActionResponse res={res} responseRef={responseRef} title={t("pqcEncrypt.responseTitle")} />
        </div>
    );
};

export default PqcEncryptForm;
