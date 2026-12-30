import { Button, Card, Checkbox, Form, Input, InputNumber, Select, Space } from "antd";
import React, { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { sendKmipRequest, toCreateOptions } from "../../utils/utils";
import { applyRotationPolicy, type RotationPolicyValues } from "../../utils/rotationPolicy";
import * as wasm from "../../wasm/pkg";
import { useActionState } from "../../hooks/useActionState";
import { ActionResponse } from "../../components/common/ActionResponse";
import type { Dayjs } from "dayjs";
import AdvancedCreateOptions from "../../components/common/AdvancedCreateOptions";
import ValidityDateFields from "../../components/common/ValidityDateFields";
import VendorAttributeFields from "../../components/common/VendorAttributeFields";
import { RotationPolicyFields } from "../../components/common/RotationPolicyFields";

interface SymKeyCreateFormData extends RotationPolicyValues {
    keyId?: string;
    algorithm: string; // options provided by WASM get_symmetric_algorithms()
    numberOfBits?: number;
    bytesB64?: string;
    tags: string[];
    sensitive: boolean;
    wrappingKeyId?: string;
    keyUsage?: string[];
    activationDate?: Dayjs;
    deactivationDate?: Dayjs;
}

type CreateResponse = {
    ObjectType: string;
    UniqueIdentifier: string;
};

const SymKeyCreateForm: React.FC<{ embedded?: boolean }> = ({ embedded = false }) => {
    const [form] = Form.useForm<SymKeyCreateFormData>();
    const { res, isLoading, responseRef, serverUrl, execute } = useActionState();
    const [algoOptions, setAlgoOptions] = useState<{ value: string; label: string }[]>([]);
    const { t } = useTranslation("actions");
    const algorithm = Form.useWatch("algorithm", form);
    // Valid key lengths: SM4 is 128-bit only; Camellia and ARIA take 128/192/256 bits.
    const bits =
        algorithm === "Sm4"
            ? { min: 128, max: 128, step: 128 }
            : algorithm === "Camellia" || algorithm === "Aria"
              ? { min: 128, max: 256, step: 64 }
              : { min: 128, max: 512, step: 128 };

    useEffect(() => {
        try {
            const opts = wasm.get_symmetric_algorithms() as { value: string; label: string }[];
            setAlgoOptions(opts);
        } catch (e) {
            console.error("Error loading symmetric algorithms from WASM:", e);
        }
    }, []);

    const onFinish = async (values: SymKeyCreateFormData) => {
        await execute(async () => {
            const request = wasm.create_sym_key_ttlv_request(
                values.keyId,
                values.tags,
                values.numberOfBits,
                values.algorithm,
                values.sensitive,
                values.bytesB64,
                { ...toCreateOptions(values), key_usage: values.keyUsage },
            );
            const result_str = await sendKmipRequest(request, serverUrl);
            if (result_str) {
                const result: CreateResponse = await wasm.parse_create_ttlv_response(result_str);
                const keyId = result.UniqueIdentifier;

                // Apply the rotation policy; a failure destroys the new key(s)
                await applyRotationPolicy(keyId, values, serverUrl);

                return t("symKeysCreate.success", { keyId });
            }
        });
    };

    return (
        <div className={embedded ? "" : "p-6"}>
            {!embedded && (
                <>
                    <h1 className="text-2xl font-bold mb-6">{t("symKeysCreate.title")}</h1>
                    <div className="mb-6 space-y-2">
                        <p>{t("symKeysCreate.intro")}</p>
                        <ul className="list-disc pl-5 space-y-1">
                            <li>{t("symKeysCreate.introBytes")}</li>
                            <li>{t("symKeysCreate.introRandom")}</li>
                            <li>{t("symKeysCreate.introDefault")}</li>
                        </ul>
                    </div>
                </>
            )}

            <Form
                form={form}
                onFinish={onFinish}
                layout="vertical"
                onValuesChange={(changed: Partial<SymKeyCreateFormData>) => {
                    if (changed.algorithm) form.setFieldValue("numberOfBits", changed.algorithm === "Sm4" ? 128 : 256);
                }}
                initialValues={{
                    algorithm: "Aes",
                    numberOfBits: 256,
                    tags: [],
                    sensitive: false,
                    enrollKeyset: false,
                }}
            >
                <Space direction="vertical" size="middle" className="w-full">
                    <Card>
                        <Form.Item
                            name="algorithm"
                            label={t("common:algorithm")}
                            rules={[{ required: true, message: t("symKeysCreate.pleaseSelectAlgorithm") }]}
                        >
                            <Select options={algoOptions} data-testid="sym-algorithm-select" />
                        </Form.Item>

                        <Form.Item name="numberOfBits" label={t("symKeysCreate.numberOfBits")} help={t("symKeysCreate.numberOfBitsHelp")}>
                            <InputNumber className="w-[200px]" {...bits} disabled={bits.min === bits.max} />
                        </Form.Item>

                        <Form.Item name="keyId" label={t("common:keyId")} help={t("symKeysCreate.keyIdHelp")}>
                            <Input placeholder={t("common:enterKeyId")} />
                        </Form.Item>

                        <Form.Item name="tags" label={t("common:tags")} help={t("symKeysCreate.tagsHelp")}>
                            <Select mode="tags" placeholder={t("common:enterTags")} open={false} />
                        </Form.Item>

                        <AdvancedCreateOptions>
                            <Form.Item name="bytesB64" label={t("symKeysCreate.keyBytes")} help={t("symKeysCreate.keyBytesHelp")}>
                                <Input.TextArea placeholder={t("symKeysCreate.enterKeyBytes")} rows={4} />
                            </Form.Item>

                            <Form.Item
                                name="wrappingKeyId"
                                label={t("symKeysCreate.wrappingKeyId")}
                                help={t("symKeysCreate.wrappingKeyIdHelp")}
                            >
                                <Input placeholder={t("symKeysCreate.enterWrappingKeyId")} />
                            </Form.Item>

                            <Form.Item name="keyUsage" label={t("symKeysCreate.keyUsage")} help={t("symKeysCreate.keyUsageHelp")}>
                                <Select
                                    mode="multiple"
                                    data-testid="key-usage-select"
                                    placeholder={t("symKeysCreate.selectKeyUsage")}
                                    options={[
                                        { label: t("symKeysCreate.usageEncrypt"), value: "Encrypt" },
                                        { label: t("symKeysCreate.usageDecrypt"), value: "Decrypt" },
                                        { label: t("symKeysCreate.usageWrapKey"), value: "WrapKey" },
                                        { label: t("symKeysCreate.usageUnwrapKey"), value: "UnwrapKey" },
                                        { label: t("symKeysCreate.usageDeriveKey"), value: "DeriveKey" },
                                    ]}
                                />
                            </Form.Item>

                            <Form.Item name="sensitive" valuePropName="checked" help={t("symKeysCreate.sensitiveHelp")}>
                                <Checkbox>{t("symKeysCreate.sensitive")}</Checkbox>
                            </Form.Item>
                            <ValidityDateFields />
                            <VendorAttributeFields />

                            <RotationPolicyFields i18nPrefix="symKeysCreate" testIdPrefix="sym" />
                        </AdvancedCreateOptions>
                    </Card>

                    <Form.Item>
                        <Button
                            type="primary"
                            htmlType="submit"
                            loading={isLoading}
                            className="w-full text-white font-medium"
                            data-testid="submit-btn"
                        >
                            {t("symKeysCreate.submit")}
                        </Button>
                    </Form.Item>
                </Space>
                <ActionResponse res={res} responseRef={responseRef} title={t("symKeysCreate.responseTitle")} />
            </Form>
        </div>
    );
};

export default SymKeyCreateForm;
