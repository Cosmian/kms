import { Button, Card, Checkbox, Form, Input, Select, Space } from "antd";
import React from "react";
import { useTranslation } from "react-i18next";
import { sendKmipRequest } from "../../utils/utils";
import {
    add_cc_attribute_ttlv_request,
    add_cc_dimension_ttlv_request,
    disable_cc_attribute_ttlv_request,
    parse_rekey_keypair_ttlv_response,
    prune_cc_access_policy_ttlv_request,
    rekey_cc_access_policy_ttlv_request,
    remove_cc_attribute_ttlv_request,
    rename_cc_attribute_ttlv_request,
} from "../../wasm/pkg";
import { useActionState } from "../../hooks/useActionState";
import { ActionResponse } from "../../components/common/ActionResponse";
import KeyIdInput from "../../components/common/KeyIdInput";

type Operation = "rekey" | "prune" | "add-attribute" | "rename-attribute" | "disable-attribute" | "remove-attribute" | "add-dimension";

const OPERATIONS: Operation[] = [
    "rekey",
    "prune",
    "add-attribute",
    "rename-attribute",
    "disable-attribute",
    "remove-attribute",
    "add-dimension",
];

const HINTS = ["Classic", "PostQuantum", "Hybridized"];

interface DimensionAttribute {
    name: string;
    hint: string;
}

interface CovercryptAccessStructureFormData {
    masterSecretKeyId: string;
    operation: Operation;
    accessPolicy?: string;
    attribute?: string;
    hint?: string;
    after?: string;
    newName?: string;
    dimension?: string;
    hierarchical?: boolean;
    attributes?: DimensionAttribute[];
}

interface RekeyKeyPairResponse {
    PrivateKeyUniqueIdentifier: string;
    PublicKeyUniqueIdentifier: string;
}

/** Build the `ReKeyKeyPair` TTLV request of `values.operation` (the matching `ckms cc` command). */
function buildRequest(values: CovercryptAccessStructureFormData): object {
    const { masterSecretKeyId: id } = values;
    const attribute = values.attribute ?? "";
    switch (values.operation) {
        case "rekey":
            return rekey_cc_access_policy_ttlv_request(id, values.accessPolicy ?? "");
        case "prune":
            return prune_cc_access_policy_ttlv_request(id, values.accessPolicy ?? "");
        case "add-attribute":
            return add_cc_attribute_ttlv_request(id, attribute, values.hint ?? "Classic", values.after);
        case "rename-attribute":
            return rename_cc_attribute_ttlv_request(id, attribute, values.newName ?? "");
        case "disable-attribute":
            return disable_cc_attribute_ttlv_request(id, attribute);
        case "remove-attribute":
            return remove_cc_attribute_ttlv_request(id, attribute);
        case "add-dimension": {
            const attributes = values.attributes ?? [];
            return add_cc_dimension_ttlv_request(
                id,
                values.dimension ?? "",
                attributes.map((a) => a.name),
                attributes.map((a) => a.hint),
                values.hierarchical ?? false,
            );
        }
    }
}

const CovercryptAccessStructureForm: React.FC = () => {
    const [form] = Form.useForm<CovercryptAccessStructureFormData>();
    const operation = Form.useWatch("operation", form) ?? "rekey";
    const { res, isLoading, responseRef, serverUrl, execute } = useActionState();
    const { t } = useTranslation("actions");

    const onFinish = async (values: CovercryptAccessStructureFormData) => {
        await execute(async () => {
            const resultStr = await sendKmipRequest(buildRequest(values), serverUrl);
            if (resultStr) {
                const result = parse_rekey_keypair_ttlv_response(resultStr) as RekeyKeyPairResponse;
                return t("covercryptAccessStructure.success", {
                    operation: t(`covercryptAccessStructure.operations.${values.operation}`),
                    privateKeyId: result.PrivateKeyUniqueIdentifier,
                    publicKeyId: result.PublicKeyUniqueIdentifier,
                });
            }
        });
    };

    const usesPolicy = operation === "rekey" || operation === "prune";
    const usesAttribute = operation !== "add-dimension" && !usesPolicy;

    return (
        <div className="p-6">
            <h1 className="text-2xl font-bold mb-6">{t("covercryptAccessStructure.title")}</h1>

            <div className="mb-8 space-y-2">
                <p>{t("covercryptAccessStructure.intro")}</p>
            </div>

            <Form
                form={form}
                onFinish={onFinish}
                layout="vertical"
                initialValues={{ operation: "rekey", hint: "Classic", hierarchical: false, attributes: [{ name: "", hint: "Classic" }] }}
            >
                <Space direction="vertical" size="middle" style={{ display: "flex" }}>
                    <Card>
                        <div className="p-4 rounded-lg space-y-4">
                            <KeyIdInput
                                form={form}
                                fieldName="masterSecretKeyId"
                                label={t("covercryptAccessStructure.masterSecretKeyId")}
                                help={t("covercryptAccessStructure.masterSecretKeyIdHelp")}
                                rules={[{ required: true, message: t("covercryptAccessStructure.pleaseEnterMasterSecretKeyId") }]}
                                placeholder={t("covercryptAccessStructure.enterMasterSecretKeyId")}
                                objectType="PrivateKey"
                            />

                            <Form.Item name="operation" label={t("covercryptAccessStructure.operation")}>
                                <Select
                                    data-testid="access-structure-operation-select"
                                    options={OPERATIONS.map((value) => ({
                                        label: t(`covercryptAccessStructure.operations.${value}`),
                                        value,
                                    }))}
                                />
                            </Form.Item>

                            {usesPolicy && (
                                <Form.Item
                                    name="accessPolicy"
                                    label={t("covercryptAccessStructure.accessPolicy")}
                                    help={t("covercryptAccessStructure.accessPolicyHelp")}
                                    rules={[{ required: true, message: t("covercryptAccessStructure.pleaseEnterAccessPolicy") }]}
                                >
                                    <Input.TextArea rows={3} className="font-mono text-sm" />
                                </Form.Item>
                            )}

                            {usesAttribute && (
                                <Form.Item
                                    name="attribute"
                                    label={t("covercryptAccessStructure.attribute")}
                                    help={t("covercryptAccessStructure.attributeHelp")}
                                    rules={[{ required: true, message: t("covercryptAccessStructure.pleaseEnterAttribute") }]}
                                >
                                    <Input placeholder="Department::Sales" />
                                </Form.Item>
                            )}

                            {operation === "add-attribute" && (
                                <>
                                    <Form.Item name="hint" label={t("covercryptAccessStructure.hint")}>
                                        <Select options={HINTS.map((value) => ({ label: value, value }))} />
                                    </Form.Item>
                                    <Form.Item
                                        name="after"
                                        label={t("covercryptAccessStructure.after")}
                                        help={t("covercryptAccessStructure.afterHelp")}
                                    >
                                        <Input />
                                    </Form.Item>
                                </>
                            )}

                            {operation === "rename-attribute" && (
                                <Form.Item
                                    name="newName"
                                    label={t("covercryptAccessStructure.newName")}
                                    rules={[{ required: true, message: t("covercryptAccessStructure.pleaseEnterNewName") }]}
                                >
                                    <Input />
                                </Form.Item>
                            )}

                            {operation === "add-dimension" && (
                                <>
                                    <Form.Item
                                        name="dimension"
                                        label={t("covercryptAccessStructure.dimension")}
                                        rules={[{ required: true, message: t("covercryptAccessStructure.pleaseEnterDimension") }]}
                                    >
                                        <Input />
                                    </Form.Item>
                                    <Form.Item
                                        name="hierarchical"
                                        valuePropName="checked"
                                        help={t("covercryptAccessStructure.hierarchicalHelp")}
                                    >
                                        <Checkbox>{t("covercryptAccessStructure.hierarchical")}</Checkbox>
                                    </Form.Item>
                                    <Form.List name="attributes">
                                        {(fields, { add, remove }) => (
                                            <>
                                                {fields.map((field) => (
                                                    <Space key={field.key} align="baseline">
                                                        <Form.Item
                                                            name={[field.name, "name"]}
                                                            rules={[
                                                                {
                                                                    required: true,
                                                                    message: t("covercryptAccessStructure.pleaseEnterAttributeName"),
                                                                },
                                                            ]}
                                                        >
                                                            <Input placeholder={t("covercryptAccessStructure.attributeName")} />
                                                        </Form.Item>
                                                        <Form.Item name={[field.name, "hint"]}>
                                                            <Select
                                                                style={{ width: 150 }}
                                                                options={HINTS.map((value) => ({ label: value, value }))}
                                                            />
                                                        </Form.Item>
                                                        {fields.length > 1 && (
                                                            <Button onClick={() => remove(field.name)}>
                                                                {t("covercryptAccessStructure.removeAttribute")}
                                                            </Button>
                                                        )}
                                                    </Space>
                                                ))}
                                                <Button onClick={() => add({ name: "", hint: "Classic" })}>
                                                    {t("covercryptAccessStructure.addAttribute")}
                                                </Button>
                                            </>
                                        )}
                                    </Form.List>
                                </>
                            )}
                        </div>
                    </Card>
                    <Form.Item>
                        <Button
                            type="primary"
                            htmlType="submit"
                            loading={isLoading}
                            className="w-full text-white font-medium"
                            data-testid="submit-btn"
                        >
                            {t("covercryptAccessStructure.submit")}
                        </Button>
                    </Form.Item>
                </Space>
            </Form>
            <ActionResponse res={res} responseRef={responseRef} title={t("covercryptAccessStructure.responseTitle")} />
        </div>
    );
};

export default CovercryptAccessStructureForm;
