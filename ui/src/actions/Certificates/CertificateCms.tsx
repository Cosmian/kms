import { Button, Card, Checkbox, Form, Input, Select, Tabs } from "antd";
import React from "react";
import { useTranslation } from "react-i18next";
import { ActionResponse } from "../../components/common/ActionResponse";
import { FormUploadDragger } from "../../components/common/FormUpload";
import { useActionState } from "../../hooks/useActionState";
import { cmsRequest, fromBase64Url, toBase64Url } from "../../utils/cms";
import { downloadFile } from "../../utils/utils";

type Operation = "sign" | "verify" | "envelope" | "open";

const HASH_ALGORITHMS = ["SHA-256", "SHA-384", "SHA-512"].map((value) => ({ value, label: value }));
const CONTENT_ENCRYPTION_ALGORITHMS = ["AES-256-CBC", "AES-192-CBC", "AES-128-CBC"].map((value) => ({ value, label: value }));
// 8 MiB server body limit: base64url grows the content by 4/3.
const MAX_CMS_FILE_SIZE = 6 * 1024 * 1024;

interface CmsFormData {
    keyId?: string;
    certificateIds?: string;
    caCertificateId?: string;
    detached?: boolean;
    hashAlgorithm?: string;
    contentEncryptionAlgorithm?: string;
    inputFile?: Uint8Array;
    fileName?: string;
    contentFile?: Uint8Array;
}

interface CmsAnswer {
    cms?: string;
    data?: string;
    valid?: boolean;
    signer_subject?: string;
    signing_time?: string;
}

const readFile = (file: File, onBytes: (bytes: Uint8Array) => void): false => {
    const reader = new FileReader();
    reader.onload = (e) => {
        if (e.target?.result instanceof ArrayBuffer) onBytes(new Uint8Array(e.target.result));
    };
    reader.readAsArrayBuffer(file);
    return false;
};

const CmsOperationForm: React.FC<{ operation: Operation }> = ({ operation }) => {
    const [form] = Form.useForm<CmsFormData>();
    const { res, isLoading, responseRef, serverUrl, execute } = useActionState();
    const { t } = useTranslation("actions");
    const text = (key: string, options?: Record<string, string>) => t(`certificateCms.${operation}.${key}`, options);

    const onFinish = async (values: CmsFormData) => {
        await execute(async () => {
            const input = values.inputFile;
            if (!input) return undefined;
            const base = values.fileName ?? "cms";
            switch (operation) {
                case "sign": {
                    const answer = await cmsRequest<CmsAnswer>(
                        "sign",
                        {
                            signing_key_id: values.keyId,
                            data: toBase64Url(input),
                            detached: values.detached ?? false,
                            hash_algorithm: values.hashAlgorithm,
                        },
                        serverUrl,
                    );
                    downloadFile(fromBase64Url(answer.cms ?? ""), `${base}.p7s`, "application/pkcs7-signature");
                    return text("success", { filename: `${base}.p7s` });
                }
                case "verify": {
                    const answer = await cmsRequest<CmsAnswer>(
                        "verify",
                        {
                            cms: toBase64Url(input),
                            ca_certificate_id: values.caCertificateId,
                            ...(values.contentFile ? { data: toBase64Url(values.contentFile) } : {}),
                        },
                        serverUrl,
                    );
                    return answer.valid
                        ? text("valid", { signer: answer.signer_subject ?? "-", time: answer.signing_time ?? "-" })
                        : text("invalid");
                }
                case "envelope": {
                    const ids = (values.certificateIds ?? "").split(/[\s,]+/).filter(Boolean);
                    const answer = await cmsRequest<CmsAnswer>(
                        "envelope",
                        {
                            recipient_certificate_ids: ids,
                            data: toBase64Url(input),
                            content_encryption_algorithm: values.contentEncryptionAlgorithm,
                        },
                        serverUrl,
                    );
                    downloadFile(fromBase64Url(answer.cms ?? ""), `${base}.p7m`, "application/pkcs7-mime");
                    return text("success", { filename: `${base}.p7m` });
                }
                case "open": {
                    const answer = await cmsRequest<CmsAnswer>(
                        "open",
                        { recipient_private_key_id: values.keyId, cms: toBase64Url(input) },
                        serverUrl,
                    );
                    const filename = base.replace(/\.p7m$/, "") || "content";
                    downloadFile(fromBase64Url(answer.data ?? ""), filename, "application/octet-stream");
                    return text("success", { filename });
                }
            }
        });
    };

    const fileItem = (name: "inputFile" | "contentFile", label: string, required: boolean) => (
        <Form.Item name={name} label={label} rules={required ? [{ required: true, message: text("pleaseSelectFile") }] : []}>
            <FormUploadDragger
                beforeUpload={(file) =>
                    readFile(file, (bytes) =>
                        form.setFieldsValue({ [name]: bytes, ...(name === "inputFile" ? { fileName: file.name } : {}) }),
                    )
                }
                maxCount={1}
                maxFileSize={MAX_CMS_FILE_SIZE}
                data-testid={`cms-${operation}-${name}`}
            >
                <p className="ant-upload-text">{t("certificateCms.uploadText")}</p>
            </FormUploadDragger>
        </Form.Item>
    );

    return (
        <Form form={form} onFinish={onFinish} layout="vertical" className="space-y-6" data-testid={`cms-${operation}-form`}>
            <p className="mb-4">{text("intro")}</p>
            <Card>
                <Form.Item name="fileName" hidden>
                    <Input />
                </Form.Item>
                {(operation === "sign" || operation === "open") && (
                    <Form.Item name="keyId" label={text("keyId")} rules={[{ required: true, message: text("pleaseEnterKeyId") }]}>
                        <Input data-testid={`cms-${operation}-key-id`} />
                    </Form.Item>
                )}
                {operation === "envelope" && (
                    <Form.Item
                        name="certificateIds"
                        label={text("certificateIds")}
                        help={text("certificateIdsHelp")}
                        rules={[{ required: true, message: text("pleaseEnterCertificateIds") }]}
                    >
                        <Input data-testid="cms-envelope-certificate-ids" />
                    </Form.Item>
                )}
                {operation === "verify" && (
                    <Form.Item
                        name="caCertificateId"
                        label={text("caCertificateId")}
                        rules={[{ required: true, message: text("pleaseEnterCaCertificateId") }]}
                    >
                        <Input data-testid="cms-verify-ca-certificate-id" />
                    </Form.Item>
                )}
                {fileItem("inputFile", text("inputFile"), true)}
                {operation === "verify" && fileItem("contentFile", text("contentFile"), false)}
                {operation === "sign" && (
                    <>
                        <Form.Item name="hashAlgorithm" label={text("hashAlgorithm")} initialValue="SHA-256">
                            <Select options={HASH_ALGORITHMS} data-testid="cms-sign-hash-algorithm" />
                        </Form.Item>
                        <Form.Item name="detached" valuePropName="checked" help={text("detachedHelp")}>
                            <Checkbox data-testid="cms-sign-detached">{text("detached")}</Checkbox>
                        </Form.Item>
                    </>
                )}
                {operation === "envelope" && (
                    <Form.Item name="contentEncryptionAlgorithm" label={text("contentEncryptionAlgorithm")} initialValue="AES-256-CBC">
                        <Select options={CONTENT_ENCRYPTION_ALGORITHMS} data-testid="cms-envelope-content-encryption-algorithm" />
                    </Form.Item>
                )}
            </Card>
            <Form.Item>
                <Button
                    type="primary"
                    htmlType="submit"
                    loading={isLoading}
                    className="w-full text-white font-medium"
                    data-testid="submit-btn"
                >
                    {text("submit")}
                </Button>
            </Form.Item>
            <ActionResponse res={res} responseRef={responseRef} title={t("certificateCms.responseTitle")} />
        </Form>
    );
};

const CertificateCmsForm: React.FC = () => {
    const { t } = useTranslation("actions");
    const operations: Operation[] = ["sign", "verify", "envelope", "open"];
    return (
        <div className="p-6">
            <h1 className="text-2xl font-bold mb-6">{t("certificateCms.title")}</h1>
            <p className="mb-6">{t("certificateCms.intro")}</p>
            <Tabs
                items={operations.map((operation) => ({
                    key: operation,
                    label: t(`certificateCms.${operation}.tab`),
                    children: <CmsOperationForm operation={operation} />,
                }))}
            />
        </div>
    );
};

export default CertificateCmsForm;
