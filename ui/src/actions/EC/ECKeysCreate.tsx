import { Button, Card, Checkbox, Form, Input, Select, Space } from "antd";
import React, { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { sendKmipRequest, toCreateOptions } from "../../utils/utils";
import { applyRotationPolicy, type RotationPolicyValues } from "../../utils/rotationPolicy";
import * as wasm from "../../wasm/pkg";
import { useActionState } from "../../hooks/useActionState";
import { ActionResponse } from "../../components/common/ActionResponse";
import KeyIdInput from "../../components/common/KeyIdInput";
import type { Dayjs } from "dayjs";
import AdvancedCreateOptions from "../../components/common/AdvancedCreateOptions";
import ValidityDateFields from "../../components/common/ValidityDateFields";
import VendorAttributeFields from "../../components/common/VendorAttributeFields";
import { RotationPolicyFields } from "../../components/common/RotationPolicyFields";

interface ECKeyCreateFormData extends RotationPolicyValues {
    privateKeyId?: string;
    curve: string;
    usage: string;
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

const ECKeyCreateForm: React.FC<{ embedded?: boolean }> = ({ embedded = false }) => {
    const [form] = Form.useForm<ECKeyCreateFormData>();
    const { res, isLoading, responseRef, serverUrl, execute } = useActionState();
    const { t } = useTranslation("actions");
    const curveOptions = useMemo(() => {
        try {
            return wasm.get_ec_algorithms() as { value: string; label: string }[];
        } catch (e) {
            console.error("Error loading EC algorithms from WASM:", e);
            return [];
        }
    }, []);

    const onFinish = async (values: ECKeyCreateFormData) => {
        await execute(async () => {
            const request = wasm.create_ec_key_pair_ttlv_request(
                values.privateKeyId,
                values.tags,
                values.curve,
                values.usage,
                values.sensitive,
                toCreateOptions(values),
            );
            const result_str = await sendKmipRequest(request, serverUrl);
            if (result_str) {
                const result: CreateKeyPairResponse = await wasm.parse_create_keypair_ttlv_response(result_str);
                const skId = result.PrivateKeyUniqueIdentifier;

                // Apply the rotation policy; a failure destroys the new key(s)
                await applyRotationPolicy(skId, values, serverUrl, [skId, result.PublicKeyUniqueIdentifier]);

                return t("ecKeysCreate.success", {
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
                    <h1 className="text-2xl font-bold mb-6">{t("ecKeysCreate.title")}</h1>
                    <div className="mb-6 space-y-2">
                        <p>{t("ecKeysCreate.intro")}</p>
                        <ul className="list-disc pl-5 space-y-1">
                            <li>{t("ecKeysCreate.introPublicKey")}</li>
                            <li>{t("ecKeysCreate.introPrivateKey")}</li>
                        </ul>
                        <p>{t("ecKeysCreate.introTags")}</p>
                    </div>
                </>
            )}

            <Form
                form={form}
                onFinish={onFinish}
                layout="vertical"
                initialValues={{
                    curve: (curveOptions.find((o) => o.value === "nist-p384") ?? curveOptions[0])?.value,
                    usage: "sign-and-key-agreement",
                    tags: [],
                    sensitive: false,
                    enrollKeyset: false,
                }}
            >
                <Space direction="vertical" size="middle" className="w-full">
                    <Card>
                        <Form.Item
                            name="curve"
                            label={t("ecKeysCreate.curve")}
                            help={t("ecKeysCreate.curveHelp")}
                            rules={[{ required: true, message: t("ecKeysCreate.pleaseSelectCurve") }]}
                        >
                            <Select options={curveOptions} data-testid="ec-curve-select" />
                        </Form.Item>

                        <Form.Item name="usage" label={t("ecKeysCreate.usage")} help={t("ecKeysCreate.usageHelp")}>
                            <Select
                                data-testid="ec-usage-select"
                                options={[
                                    { value: "sign-and-key-agreement", label: t("ecKeysCreate.usageSignAndKeyAgreement") },
                                    { value: "sign", label: t("ecKeysCreate.usageSign") },
                                    { value: "key-agreement", label: t("ecKeysCreate.usageKeyAgreement") },
                                ]}
                            />
                        </Form.Item>

                        <Form.Item name="privateKeyId" label={t("ecKeysCreate.privateKeyId")} help={t("ecKeysCreate.privateKeyIdHelp")}>
                            <Input placeholder={t("ecKeysCreate.enterPrivateKeyId")} />
                        </Form.Item>

                        <Form.Item name="tags" label={t("common:tags")} help={t("ecKeysCreate.tagsHelp")}>
                            <Select mode="tags" placeholder={t("common:enterTags")} open={false} />
                        </Form.Item>

                        <AdvancedCreateOptions>
                            <KeyIdInput
                                form={form}
                                fieldName="wrappingKeyId"
                                label={t("ecKeysCreate.wrappingKeyId")}
                                help={t("ecKeysCreate.wrappingKeyIdHelp")}
                                placeholder={t("ecKeysCreate.enterWrappingKeyId")}
                                objectType="SymmetricKey"
                            />

                            <Form.Item name="sensitive" valuePropName="checked" help={t("ecKeysCreate.sensitiveHelp")}>
                                <Checkbox>{t("ecKeysCreate.sensitive")}</Checkbox>
                            </Form.Item>
                            <ValidityDateFields />
                            <VendorAttributeFields />

                            <RotationPolicyFields i18nPrefix="ecKeysCreate" testIdPrefix="ec" />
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
                            {t("ecKeysCreate.submit")}
                        </Button>
                    </Form.Item>
                </Space>
            </Form>
            <ActionResponse res={res} responseRef={responseRef} title={t("ecKeysCreate.responseTitle")} />
        </div>
    );
};

export default ECKeyCreateForm;
