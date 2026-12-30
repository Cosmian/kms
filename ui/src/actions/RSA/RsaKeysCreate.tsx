import { Button, Card, Checkbox, Form, Input, InputNumber, Select, Space } from "antd";
import React from "react";
import { useTranslation } from "react-i18next";
import { sendKmipRequest, toCreateOptions } from "../../utils/utils";
import { applyRotationPolicy, type RotationPolicyValues } from "../../utils/rotationPolicy";
import { create_rsa_key_pair_ttlv_request, parse_create_keypair_ttlv_response } from "../../wasm/pkg";
import { useActionState } from "../../hooks/useActionState";
import { ActionResponse } from "../../components/common/ActionResponse";
import KeyIdInput from "../../components/common/KeyIdInput";
import type { Dayjs } from "dayjs";
import AdvancedCreateOptions from "../../components/common/AdvancedCreateOptions";
import ValidityDateFields from "../../components/common/ValidityDateFields";
import VendorAttributeFields from "../../components/common/VendorAttributeFields";
import { RotationPolicyFields } from "../../components/common/RotationPolicyFields";

interface RsaKeyCreateFormData extends RotationPolicyValues {
    privateKeyId?: string;
    sizeInBits: number;
    tags: string[];
    sensitive: boolean;
    wrappingKeyId?: string;
    activationDate?: Dayjs;
    deactivationDate?: Dayjs;
}

type CreateKeyPairResponse = {
    PrivateKeyUniqueIdentifier: string;
    PublicKeyUniqueIdentifier: string;
};

const RsaKeyCreateForm: React.FC<{ embedded?: boolean }> = ({ embedded = false }) => {
    const [form] = Form.useForm<RsaKeyCreateFormData>();
    const { res, isLoading, responseRef, serverUrl, execute } = useActionState();
    const { t } = useTranslation("actions");

    const onFinish = async (values: RsaKeyCreateFormData) => {
        await execute(async () => {
            const request = create_rsa_key_pair_ttlv_request(
                values.privateKeyId,
                values.tags,
                values.sizeInBits,
                values.sensitive,
                toCreateOptions(values),
            );
            const result_str = await sendKmipRequest(request, serverUrl);
            if (result_str) {
                const result: CreateKeyPairResponse = await parse_create_keypair_ttlv_response(result_str);
                const skId = result.PrivateKeyUniqueIdentifier;

                // Apply the rotation policy; a failure destroys the new key(s)
                await applyRotationPolicy(skId, values, serverUrl, [skId, result.PublicKeyUniqueIdentifier]);

                return t("rsaKeysCreate.success", {
                    privateKeyId: skId,
                    publicKeyId: result.PublicKeyUniqueIdentifier,
                });
            }
        });
    };

    return (
        <div className={embedded ? "" : "p-6"}>
            {!embedded && (
                <>
                    <h1 className="text-2xl font-bold mb-6">{t("rsaKeysCreate.title")}</h1>
                    <div className="mb-6 space-y-2">
                        <p>{t("rsaKeysCreate.intro")}</p>
                        <ul className="list-disc pl-5 space-y-1">
                            <li>{t("rsaKeysCreate.introPublicKey")}</li>
                            <li>{t("rsaKeysCreate.introPrivateKey")}</li>
                        </ul>
                        <p>{t("rsaKeysCreate.introTags")}</p>
                    </div>
                </>
            )}

            <Form
                form={form}
                onFinish={onFinish}
                layout="vertical"
                initialValues={{
                    sizeInBits: 4096,
                    tags: [],
                    sensitive: false,
                    enrollKeyset: false,
                }}
            >
                <Space direction="vertical" size="middle" className="w-full">
                    <Card>
                        <Form.Item
                            name="sizeInBits"
                            label={t("rsaKeysCreate.sizeInBits")}
                            help={t("rsaKeysCreate.sizeInBitsHelp")}
                            rules={[{ required: true, message: t("rsaKeysCreate.pleaseSpecifySize") }]}
                        >
                            <InputNumber className="w-[200px]" min={1024} step={1024} max={8192} />
                        </Form.Item>

                        <Form.Item name="privateKeyId" label={t("rsaKeysCreate.privateKeyId")} help={t("rsaKeysCreate.privateKeyIdHelp")}>
                            <Input placeholder={t("rsaKeysCreate.enterPrivateKeyId")} />
                        </Form.Item>

                        <Form.Item name="tags" label={t("common:tags")} help={t("rsaKeysCreate.tagsHelp")}>
                            <Select mode="tags" placeholder={t("common:enterTags")} open={false} />
                        </Form.Item>

                        <AdvancedCreateOptions>
                            <KeyIdInput
                                form={form}
                                fieldName="wrappingKeyId"
                                label={t("rsaKeysCreate.wrappingKeyId")}
                                help={t("rsaKeysCreate.wrappingKeyIdHelp")}
                                placeholder={t("rsaKeysCreate.enterWrappingKeyId")}
                                objectType="SymmetricKey"
                            />

                            <Form.Item name="sensitive" valuePropName="checked" help={t("rsaKeysCreate.sensitiveHelp")}>
                                <Checkbox>{t("rsaKeysCreate.sensitive")}</Checkbox>
                            </Form.Item>
                            <ValidityDateFields />
                            <VendorAttributeFields />

                            <RotationPolicyFields i18nPrefix="rsaKeysCreate" testIdPrefix="rsa" />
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
                            {t("rsaKeysCreate.submit")}
                        </Button>
                    </Form.Item>
                </Space>
            </Form>
            <ActionResponse res={res} responseRef={responseRef} title={t("rsaKeysCreate.responseTitle")} />
        </div>
    );
};

export default RsaKeyCreateForm;
