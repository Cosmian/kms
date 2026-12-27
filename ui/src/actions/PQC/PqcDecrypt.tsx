import { Button, Card, Form, Input, Select, Space } from "antd";
import React from "react";
import { useTranslation } from "react-i18next";
import { FormUploadDragger } from "../../components/common/FormUpload";
import { getMimeType, saveDecryptedFile, sendKmipRequest } from "../../utils/utils";
import { type KemDemCiphertext, kemDemDecrypt, parseKemDem } from "../../utils/kemDem";
import { decrypt_ec_ttlv_request, parse_decrypt_ttlv_response } from "../../wasm/pkg";
import { useActionState } from "../../hooks/useActionState";
import { ActionResponse } from "../../components/common/ActionResponse";
import KeyIdInput from "../../components/common/KeyIdInput";

interface PqcDecryptFormData {
    inputFile: Uint8Array;
    fileName: string;
    keyId?: string;
    tags?: string[];
}

const PqcDecryptForm: React.FC = () => {
    const [form] = Form.useForm<PqcDecryptFormData>();
    const { res, isLoading, responseRef, serverUrl, execute } = useActionState();
    const { t } = useTranslation("actions");

    const onFinish = async (values: PqcDecryptFormData) => {
        const id = values.keyId ? values.keyId : values.tags ? JSON.stringify(values.tags) : undefined;
        await execute(async () => {
            if (id == undefined) {
                throw new Error(t("pqcDecrypt.missingKeyId"));
            }
            // Refuse a malformed file before any KMS call
            let parsed: KemDemCiphertext;
            try {
                parsed = parseKemDem(values.inputFile);
            } catch {
                throw new Error(t("pqcDecrypt.invalidFile"));
            }
            const request = decrypt_ec_ttlv_request(id, parsed.encapsulation);
            const result_str = await sendKmipRequest(request, serverUrl);
            if (result_str) {
                const response = await parse_decrypt_ttlv_response(result_str);
                const data = (response as Record<string, unknown>).Data as Uint8Array | number[] | undefined;
                if (!data) {
                    throw new Error(t("pqcDecrypt.emptyData"));
                }
                const sharedSecret = data instanceof Uint8Array ? data : new Uint8Array(data);
                let plaintext: Uint8Array;
                try {
                    plaintext = await kemDemDecrypt(parsed, sharedSecret);
                } catch {
                    throw new Error(t("pqcDecrypt.decryptFailed"));
                } finally {
                    // best effort: afterwards the secret only lives in a non-extractable CryptoKey
                    sharedSecret.fill(0);
                    data.fill(0);
                }
                const name = values.fileName.endsWith(".enc") ? values.fileName.slice(0, -4) : values.fileName;
                const fileName = name.includes(".") ? name : `${name}.plain`;
                saveDecryptedFile(plaintext, fileName, getMimeType(fileName));
                return t("pqcDecrypt.success");
            }
        });
    };

    return (
        <div className="p-6">
            <h1 className="text-2xl font-bold mb-6">{t("pqcDecrypt.title")}</h1>

            <div className="mb-8 space-y-2">
                <p>{t("pqcDecrypt.intro")}</p>
                <p>{t("pqcDecrypt.introKey")}</p>
            </div>

            <Form form={form} onFinish={onFinish} layout="vertical">
                <Space direction="vertical" size="middle" style={{ display: "flex" }}>
                    <Card>
                        <h3 className="text-m font-bold mb-4">{t("pqcDecrypt.inputFile")}</h3>
                        <Form.Item name="fileName" style={{ display: "none" }}>
                            <Input />
                        </Form.Item>
                        <Form.Item name="inputFile" rules={[{ required: true, message: t("pqcDecrypt.pleaseSelectFile") }]}>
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
                                <p className="ant-upload-text">{t("pqcDecrypt.uploadText")}</p>
                            </FormUploadDragger>
                        </Form.Item>
                    </Card>
                    <Card>
                        <h3 className="text-m font-bold mb-4">{t("pqcDecrypt.keyIdentification")}</h3>
                        <KeyIdInput
                            form={form}
                            fieldName="keyId"
                            label={t("pqcDecrypt.privateKeyId")}
                            help={t("pqcDecrypt.privateKeyIdHelp")}
                            placeholder={t("pqcDecrypt.enterPrivateKeyId")}
                            objectType="PrivateKey"
                            data-testid="pqc-decrypt-key-id"
                        />

                        <Form.Item name="tags" label={t("common:tags")} help={t("pqcDecrypt.tagsHelp")} data-testid="pqc-decrypt-tags">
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
                            {t("pqcDecrypt.submit")}
                        </Button>
                    </Form.Item>
                </Space>
            </Form>
            <ActionResponse res={res} responseRef={responseRef} title={t("pqcDecrypt.responseTitle")} />
        </div>
    );
};

export default PqcDecryptForm;
