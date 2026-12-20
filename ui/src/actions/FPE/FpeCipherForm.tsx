import { Alert, Button, Card, Form, Input, Select, Space } from "antd";
import React, { useEffect } from "react";
import { useTranslation } from "react-i18next";
import KeyIdInput from "../../components/common/KeyIdInput";
import { useActionState } from "../../hooks/useActionState";
import { hexToBytes, sendKmipRequest } from "../../utils/utils";
import * as wasm from "../../wasm/pkg";

interface FpeCipherFormData {
    keyId?: string;
    tags?: string[];
    dataType: string;
    alphabet?: string;
    tweak?: string;
    text: string;
}

interface FpeCipherFormProps {
    mode: "encrypt" | "decrypt";
}

/** Build the authenticated_data bytes that the KMS server expects for FPE. */
function buildAuthenticatedData(dataType: string, alphabet?: string): Uint8Array | undefined {
    if (dataType === "text") {
        const alpha = alphabet ?? "alpha_numeric";
        return new TextEncoder().encode(alpha);
    }
    if (dataType === "integer") {
        const alpha = alphabet ?? "numeric";
        return new TextEncoder().encode(JSON.stringify({ type: "integer", alphabet: alpha }));
    }
    if (dataType === "float") {
        return new TextEncoder().encode(JSON.stringify({ type: "float" }));
    }
    return undefined;
}

const HEX_RE = /^[0-9a-fA-F]*$/;

function parseTweakHex(hex: string, prefix: "fpeEncrypt" | "fpeDecrypt", t: (key: string) => string): Uint8Array {
    if (hex.length % 2 !== 0) {
        throw new Error(t(`${prefix}.tweakEvenHexError`));
    }
    if (!HEX_RE.test(hex)) {
        throw new Error(t(`${prefix}.tweakHexCharsError`));
    }
    return hexToBytes(hex);
}

export const FpeCipherForm: React.FC<FpeCipherFormProps> = ({ mode }) => {
    const isEncrypt = mode === "encrypt";
    const prefix = isEncrypt ? "fpeEncrypt" : "fpeDecrypt";
    const [form] = Form.useForm<FpeCipherFormData>();
    const { res, isLoading, responseRef, serverUrl, execute } = useActionState();
    const { t } = useTranslation("actions");
    const dataType = Form.useWatch("dataType", form);

    const dataTypes = [
        { label: t(`${prefix}.dataTypeText`), value: "text" },
        { label: t(`${prefix}.dataTypeInteger`), value: "integer" },
        { label: t(`${prefix}.dataTypeFloat`), value: "float" },
    ];
    const alphabetPresets = [
        { label: t(`${prefix}.alphabetAlphaNumeric`), value: "alpha_numeric" },
        { label: t(`${prefix}.alphabetNumeric`), value: "numeric" },
        { label: t(`${prefix}.alphabetAlphaLower`), value: "alpha_lower" },
        { label: t(`${prefix}.alphabetAlphaUpper`), value: "alpha_upper" },
        { label: t(`${prefix}.alphabetAlpha`), value: "alpha" },
        { label: t(`${prefix}.alphabetHexaDecimal`), value: "hexa_decimal" },
        { label: t(`${prefix}.alphabetChinese`), value: "chinese" },
        { label: t(`${prefix}.alphabetLatin1Sup`), value: "latin1sup" },
    ];

    useEffect(() => {
        if (dataType === "text") {
            form.setFieldValue("alphabet", "alpha_numeric");
        } else if (dataType === "integer") {
            form.setFieldValue("alphabet", "numeric");
        }
    }, [dataType, form]);

    const onFinish = (values: FpeCipherFormData) =>
        execute(async () => {
            try {
                // Validate tweak early so we get a clear error even if key ID is missing
                const tweak = values.tweak ? parseTweakHex(values.tweak, prefix, t) : undefined;

                const id = values.keyId ? values.keyId : values.tags ? JSON.stringify(values.tags) : undefined;
                if (id === undefined) {
                    return `${t("common:errorPrefix")}${t(`${prefix}.missingKeyId`)}`;
                }

                const inputBytes = new TextEncoder().encode(values.text);
                const authenticatedData = buildAuthenticatedData(values.dataType, values.alphabet);

                const request = isEncrypt
                    ? wasm.encrypt_fpe_ttlv_request(id, inputBytes, tweak, authenticatedData)
                    : wasm.decrypt_fpe_ttlv_request(id, inputBytes, tweak, authenticatedData);
                const result_str = await sendKmipRequest(request, serverUrl);
                if (!result_str) {
                    return `${t("common:errorPrefix")}${t(`${prefix}.noResponse`)}`;
                }
                const response = isEncrypt
                    ? await wasm.parse_encrypt_ttlv_response(result_str)
                    : await wasm.parse_decrypt_ttlv_response(result_str);
                const typed = response as { Data?: number[] };
                if (typed.Data) {
                    const resultText = new TextDecoder().decode(new Uint8Array(typed.Data));
                    return t(isEncrypt ? "fpeEncrypt.ciphertext" : "fpeDecrypt.plaintext", { value: resultText });
                }
                return `${t("common:errorPrefix")}${t(`${prefix}.emptyResponse`)}`;
            } catch (e) {
                console.error(`FPE ${mode} error:`, e);
                return `${t("common:errorPrefix")}${e}`;
            }
        });

    return (
        <div className="rounded-lg p-6 m-4">
            <h1 className="text-2xl font-bold mb-6">{t(`${prefix}.title`)}</h1>

            <div className="mb-8 space-y-2">
                <p>{t(`${prefix}.intro`)}</p>
                <ul className="list-disc pl-5 space-y-1">
                    <li>{t(`${prefix}.bullet1`)}</li>
                    <li>{t(`${prefix}.bullet2`)}</li>
                    {isEncrypt && <li>{t("fpeEncrypt.bullet3")}</li>}
                </ul>
            </div>

            <Form form={form} onFinish={onFinish} layout="vertical" initialValues={{ dataType: "text", alphabet: "alpha_numeric" }}>
                <Space direction="vertical" size="middle" style={{ display: "flex" }}>
                    <Card>
                        <Form.Item
                            name="text"
                            label={t(isEncrypt ? "fpeEncrypt.plaintext" : "fpeDecrypt.ciphertext")}
                            rules={[
                                {
                                    required: true,
                                    message: t(isEncrypt ? "fpeEncrypt.pleaseEnterPlaintext" : "fpeDecrypt.pleaseEnterCiphertext"),
                                },
                            ]}
                            help={t(isEncrypt ? "fpeEncrypt.plaintextHelp" : "fpeDecrypt.ciphertextHelp")}
                        >
                            <Input.TextArea
                                data-testid={isEncrypt ? "fpe-plaintext" : "fpe-ciphertext"}
                                placeholder={t(isEncrypt ? "fpeEncrypt.plaintextPlaceholder" : "fpeDecrypt.ciphertextPlaceholder")}
                                rows={3}
                            />
                        </Form.Item>
                    </Card>

                    <Card>
                        <h3 className="text-m font-bold mb-4">{t(`${prefix}.keyIdentification`)}</h3>
                        <KeyIdInput
                            form={form}
                            fieldName="keyId"
                            label={t("common:keyId")}
                            help={t(`${prefix}.keyIdHelp`)}
                            placeholder={t("common:enterKeyId")}
                            objectType="SymmetricKey"
                        />

                        <Form.Item name="tags" label={t("common:tags")} help={t(`${prefix}.tagsHelp`)}>
                            <Select mode="tags" placeholder={t("common:enterTags")} open={false} />
                        </Form.Item>
                    </Card>

                    <Card>
                        <Form.Item
                            name="dataType"
                            label={t(`${prefix}.dataType`)}
                            rules={[{ required: true }]}
                            help={t(isEncrypt ? "fpeEncrypt.dataTypeHelpEncrypt" : "fpeDecrypt.dataTypeHelpDecrypt")}
                        >
                            <Select data-testid="fpe-datatype-select" options={dataTypes} />
                        </Form.Item>

                        {dataType === "text" && (
                            <Form.Item name="alphabet" label={t(`${prefix}.alphabet`)} help={t(`${prefix}.alphabetHelpText`)}>
                                <Select data-testid="fpe-alphabet-select" options={alphabetPresets} />
                            </Form.Item>
                        )}

                        {dataType === "integer" && (
                            <Form.Item name="alphabet" label={t(`${prefix}.radixAlphabet`)} help={t(`${prefix}.radixAlphabetHelpInteger`)}>
                                <Select
                                    data-testid="fpe-alphabet-select"
                                    options={[
                                        { label: t(`${prefix}.alphabetNumericBase10`), value: "numeric" },
                                        { label: t(`${prefix}.alphabetHexaDecimalBase16`), value: "hexa_decimal" },
                                    ]}
                                />
                            </Form.Item>
                        )}

                        <Form.Item name="tweak" label={t(`${prefix}.tweak`)} help={t(`${prefix}.tweakHelp`)}>
                            <Input placeholder={t(`${prefix}.tweakPlaceholder`)} />
                        </Form.Item>
                    </Card>

                    <Button type="primary" htmlType="submit" loading={isLoading} data-testid="submit-btn">
                        {t(`${prefix}.submit`)}
                    </Button>
                </Space>
            </Form>

            {res && (
                <div ref={responseRef} className="mt-6">
                    <Alert
                        message={res.startsWith(t("common:errorPrefix")) ? t("common:error") : t(`${prefix}.success`)}
                        description={
                            <div data-testid="response-output" className="break-all font-mono text-sm whitespace-pre-wrap">
                                {res}
                            </div>
                        }
                        type={res.startsWith(t("common:errorPrefix")) ? "error" : "success"}
                        showIcon
                    />
                </div>
            )}
        </div>
    );
};
