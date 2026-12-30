import { Button, Card, Checkbox, Divider, Form, Input, InputNumber, Select, Space } from "antd";
import React, { useMemo } from "react";
import { Trans, useTranslation } from "react-i18next";
import { useBranding } from "../../contexts/useBranding";
import { sendKmipRequest, toCreateOptions } from "../../utils/utils";
import { applyRotationPolicy, type RotationPolicyValues } from "../../utils/rotationPolicy";
import * as wasm from "../../wasm/pkg";
import { useActionState } from "../../hooks/useActionState";
import { ActionResponse } from "../../components/common/ActionResponse";
import type { Dayjs } from "dayjs";
import AdvancedCreateOptions from "../../components/common/AdvancedCreateOptions";
import ValidityDateFields from "../../components/common/ValidityDateFields";
import VendorAttributeFields from "../../components/common/VendorAttributeFields";

interface PqcKeyCreateFormData extends RotationPolicyValues {
    algorithm: string;
    tags: string[];
    sensitive: boolean;
    hsmPrivateKeyId?: string;
    hssParameters?: string;
    activationDate?: Dayjs;
    deactivationDate?: Dayjs;
}

/** HSS/LMS key pairs are created on an HSM (non-FIPS builds only). */
const HSS_LMS = "hss-lms";

type CreateKeyPairResponse = {
    PrivateKeyUniqueIdentifier: string;
    PublicKeyUniqueIdentifier: string;
};

const PqcKeysCreateForm: React.FC<{ embedded?: boolean }> = ({ embedded = false }) => {
    const [form] = Form.useForm<PqcKeyCreateFormData>();
    const { res, isLoading, responseRef, serverUrl, execute } = useActionState();
    const { t } = useTranslation("actions");
    const branding = useBranding();
    const isHssLms = Form.useWatch("algorithm", form) === HSS_LMS;
    const algorithmOptions = useMemo(() => {
        try {
            const opts = wasm.get_pqc_algorithms() as { value: string; label: string }[];
            const hidden = branding.hiddenPqcAlgorithms ?? [];
            return opts.filter((o) => !hidden.includes(o.value));
        } catch (e) {
            console.error("Error loading PQC algorithms from WASM:", e);
            return [];
        }
    }, [branding.hiddenPqcAlgorithms]);

    const onFinish = async (values: PqcKeyCreateFormData) => {
        await execute(async () => {
            const request =
                values.algorithm === HSS_LMS
                    ? wasm.create_hss_lms_key_pair_ttlv_request(
                          values.hsmPrivateKeyId ?? "",
                          values.hssParameters ?? "",
                          values.tags,
                          toCreateOptions(values),
                      )
                    : wasm.create_pqc_key_pair_ttlv_request(values.tags, values.algorithm, values.sensitive, toCreateOptions(values));
            const result_str = await sendKmipRequest(request, serverUrl);
            if (result_str) {
                const result: CreateKeyPairResponse = await wasm.parse_create_keypair_ttlv_response(result_str);
                const skId = result.PrivateKeyUniqueIdentifier;

                // Apply the rotation policy; a failure destroys the new key(s)
                await applyRotationPolicy(skId, values, serverUrl, [skId, result.PublicKeyUniqueIdentifier]);

                return t("pqcKeysCreate.success", {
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
                    <h1 className="text-2xl font-bold mb-6">{t("pqcKeysCreate.title")}</h1>
                    <div className="mb-6 space-y-2">
                        <p>{t("pqcKeysCreate.intro")}</p>
                        <ul className="list-disc pl-5 space-y-1">
                            <li>
                                <Trans ns="actions" i18nKey="pqcKeysCreate.introMlKem" components={{ strong: <strong /> }} />
                            </li>
                            <li>
                                <Trans ns="actions" i18nKey="pqcKeysCreate.introHybridKem" components={{ strong: <strong /> }} />
                            </li>
                            <li>
                                <Trans ns="actions" i18nKey="pqcKeysCreate.introMlDsa" components={{ strong: <strong /> }} />
                            </li>
                            <li>
                                <Trans ns="actions" i18nKey="pqcKeysCreate.introSlhDsa" components={{ strong: <strong /> }} />
                            </li>
                            <li>
                                <Trans ns="actions" i18nKey="pqcKeysCreate.introHssLms" components={{ strong: <strong /> }} />
                            </li>
                        </ul>
                        <p>{t("pqcKeysCreate.introTags")}</p>
                    </div>
                </>
            )}

            <Form
                form={form}
                onFinish={onFinish}
                layout="vertical"
                initialValues={{
                    algorithm: algorithmOptions[0]?.value,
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
                            help={t("pqcKeysCreate.algorithmHelp")}
                            rules={[{ required: true, message: t("pqcKeysCreate.pleaseSelectAlgorithm") }]}
                        >
                            <Select options={algorithmOptions} data-testid="pqc-algorithm-select" />
                        </Form.Item>

                        <Form.Item name="tags" label={t("common:tags")} help={t("pqcKeysCreate.tagsHelp")}>
                            <Select mode="tags" placeholder={t("common:enterTags")} open={false} />
                        </Form.Item>

                        {isHssLms && (
                            <>
                                <Form.Item
                                    name="hsmPrivateKeyId"
                                    label={t("pqcKeysCreate.hsmPrivateKeyId")}
                                    extra={t("pqcKeysCreate.hsmPrivateKeyIdHelp")}
                                    rules={[{ required: true, message: t("pqcKeysCreate.pleaseEnterHsmPrivateKeyId") }]}
                                >
                                    <Input placeholder="hsm::0::my-hss-key" data-testid="pqc-hss-private-key-id" />
                                </Form.Item>
                                <Form.Item
                                    name="hssParameters"
                                    label={t("pqcKeysCreate.hssParameters")}
                                    extra={t("pqcKeysCreate.hssParametersHelp")}
                                    rules={[{ required: true, message: t("pqcKeysCreate.pleaseEnterHssParameters") }]}
                                >
                                    <Input
                                        placeholder="LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4,LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8"
                                        data-testid="pqc-hss-parameters"
                                    />
                                </Form.Item>
                            </>
                        )}

                        <AdvancedCreateOptions>
                            {!isHssLms && (
                                <Form.Item name="sensitive" valuePropName="checked" help={t("pqcKeysCreate.sensitiveHelp")}>
                                    <Checkbox>{t("pqcKeysCreate.sensitive")}</Checkbox>
                                </Form.Item>
                            )}
                            <ValidityDateFields />
                            <VendorAttributeFields />

                            <Divider orientation="left" plain>
                                {t("pqcKeysCreate.rotationPolicy")}
                            </Divider>

                            <Form.Item name="rotateName" label={t("pqcKeysCreate.rotateName")} help={t("pqcKeysCreate.rotateNameHelp")}>
                                <Input placeholder={t("pqcKeysCreate.rotateNamePlaceholder")} data-testid="pqc-rotation-name" />
                            </Form.Item>

                            <Form.Item
                                name="rotateInterval"
                                label={t("pqcKeysCreate.rotateInterval")}
                                help={t("pqcKeysCreate.rotateIntervalHelp")}
                            >
                                <InputNumber
                                    className="w-[200px]"
                                    min={0}
                                    precision={0}
                                    placeholder={t("pqcKeysCreate.rotateIntervalPlaceholder")}
                                    data-testid="pqc-rotation-interval"
                                />
                            </Form.Item>

                            <Form.Item
                                name="rotateOffset"
                                label={t("pqcKeysCreate.rotateOffset")}
                                help={t("pqcKeysCreate.rotateOffsetHelp")}
                            >
                                <InputNumber
                                    className="w-[200px]"
                                    min={0}
                                    precision={0}
                                    placeholder={t("pqcKeysCreate.rotateOffsetPlaceholder")}
                                    data-testid="pqc-rotation-offset"
                                />
                            </Form.Item>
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
                            {t("pqcKeysCreate.submit")}
                        </Button>
                    </Form.Item>
                </Space>
            </Form>
            <ActionResponse res={res} responseRef={responseRef} title={t("pqcKeysCreate.responseTitle")} />
        </div>
    );
};

export default PqcKeysCreateForm;
