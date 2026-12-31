import { Button, Card, Form, Input, Select, Space, Typography } from "antd";
import dayjs from "dayjs";
import React, { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { sendKmipRequest } from "../../utils/utils";
import {
    get_crypto_algorithms,
    parse_set_attribute_ttlv_response,
    set_attribute_ttlv_request,
    set_vendor_attribute_spec_ttlv_request,
    set_vendor_attribute_ttlv_request,
} from "../../wasm/pkg/cosmian_kms_client_wasm";
import { useActionState } from "../../hooks/useActionState";
import {
    ATTRIBUTE_REGISTRY,
    SET_MODIFY_ATTRIBUTES,
    VENDOR_ATTRIBUTE_OPTION,
    VENDOR_ATTRIBUTE_TYPES,
    type AlgoOption,
} from "./attributeRegistry";
import AttributeValueInput from "./AttributeValueInput";
import KeyIdInput from "../../components/common/KeyIdInput";
import VendorAttributeFields from "../../components/common/VendorAttributeFields";

const { Title } = Typography;
const { Option } = Select;

interface AttributeSetFormData {
    id?: string;
    tags?: string[];
    attribute_name: string;
    attribute_value: string | string[];
    vendor_identification?: string;
    vendor_attribute_name?: string;
    vendor_attribute_type?: string;
    vendorAttributes?: string[];
}

const AttributeSetForm: React.FC = () => {
    const [form] = Form.useForm<AttributeSetFormData>();
    const { res, isLoading, responseRef, serverUrl, execute } = useActionState();
    const [selectedAttributeName, setSelectedAttributeName] = useState<string | undefined>(undefined);
    const [cryptoAlgorithms, setCryptoAlgorithms] = useState<AlgoOption[]>([]);
    const { t } = useTranslation("actions");
    const attrLabel = (value: string, fallback: string) => t(`attribute.${value}`, { defaultValue: fallback });

    useEffect(() => {
        try {
            const opts = get_crypto_algorithms() as AlgoOption[];
            if (Array.isArray(opts)) setCryptoAlgorithms(opts);
        } catch {
            // ignore; WASM not ready or not built yet
            // keep empty list which renders as empty select
        }
    }, []);

    const onAttributeNameChange = (value: string) => {
        setSelectedAttributeName(value);
        form.setFieldsValue({ attribute_value: undefined });
    };

    const onFinish = async (values: AttributeSetFormData) => {
        const id = values.id ? values.id : values.tags ? JSON.stringify(values.tags) : undefined;
        await execute(async () => {
            if (id == undefined) {
                throw new Error(t("attributeSet.missingObjectId"));
            }

            if (
                !values.attribute_name ||
                !values.attribute_value ||
                (Array.isArray(values.attribute_value) && values.attribute_value.length === 0)
            ) {
                throw new Error(t("attributeSet.missingAttribute"));
            }

            // Normalise: multi-select (key_usage) returns string[]; join to CSV for Rust
            let attributeValue = Array.isArray(values.attribute_value) ? values.attribute_value.join(",") : values.attribute_value;

            // Date attributes: convert DatePicker value to Unix timestamp in seconds
            const entry = ATTRIBUTE_REGISTRY.find((a) => a.value === values.attribute_name);
            if (entry?.inputType === "date" && attributeValue) {
                const date = dayjs(attributeValue);
                attributeValue = Math.floor(date.valueOf() / 1000).toString();
            }
            const request =
                values.attribute_name === VENDOR_ATTRIBUTE_OPTION
                    ? set_vendor_attribute_ttlv_request(
                          id,
                          values.vendor_identification ?? "",
                          values.vendor_attribute_name ?? "",
                          values.vendor_attribute_type ?? "text",
                          attributeValue,
                      )
                    : set_attribute_ttlv_request(id, values.attribute_name, attributeValue);
            // Each additional custom attribute is its own SetAttribute request, as `ckms attributes set`
            // does for a repeated `--vendor-attribute`; a malformed one fails before anything is sent.
            const extraRequests = (values.vendorAttributes ?? []).map((spec) => set_vendor_attribute_spec_ttlv_request(id, spec));
            const result_str = await sendKmipRequest(request, serverUrl);
            for (const extra of extraRequests) {
                await sendKmipRequest(extra, serverUrl);
            }

            if (result_str) {
                const response = parse_set_attribute_ttlv_response(result_str);
                return t("attributeSet.success", { id: response.UniqueIdentifier });
            }
        });
    };

    return (
        <div className="p-6">
            <Title level={2}>{t("attributeSet.title")}</Title>
            <div className="mb-8 space-y-2">
                <div>{t("attributeSet.intro")}</div>
                <div className="text-sm text-yellow-600 dark:text-yellow-400">{t("attributeSet.introWarning")}</div>
            </div>

            <Form form={form} onFinish={onFinish} layout="vertical" initialValues={{}}>
                <Space direction="vertical" size="middle" style={{ display: "flex" }}>
                    <Card title={t("attributeSet.cardIdentification")}>
                        <div className="mb-5">{t("attributeSet.identifyHint")}</div>

                        <KeyIdInput
                            form={form}
                            fieldName="id"
                            label={t("common:objectId")}
                            help={t("common:objectIdHelp")}
                            placeholder={t("common:enterObjectId")}
                        />

                        <Form.Item name="tags" label={t("common:tags")} help={t("common:tagsHelp")}>
                            <Select mode="tags" style={{ width: "100%" }} placeholder={t("common:enterTags")} tokenSeparators={[","]} />
                        </Form.Item>
                    </Card>

                    <Card title={t("attributeSet.cardSetting")}>
                        <div className="mb-5">{t("attributeSet.settingHint")}</div>

                        <Form.Item
                            name="attribute_name"
                            label={t("attributeSet.attributeName")}
                            rules={[{ required: true, message: t("attributeSet.pleaseSelectAttributeName") }]}
                            help={t("attributeSet.attributeNameHelp")}
                        >
                            <Select
                                data-testid="attribute-name-select"
                                placeholder={t("attributeSet.selectAttributeName")}
                                onChange={onAttributeNameChange}
                            >
                                {SET_MODIFY_ATTRIBUTES.map((attr) => (
                                    <Option key={attr.value} value={attr.value}>
                                        {attrLabel(attr.value, attr.label)}
                                    </Option>
                                ))}
                                <Option key={VENDOR_ATTRIBUTE_OPTION} value={VENDOR_ATTRIBUTE_OPTION}>
                                    {t("attributeSet.vendorAttribute")}
                                </Option>
                            </Select>
                        </Form.Item>

                        {selectedAttributeName === VENDOR_ATTRIBUTE_OPTION ? (
                            <>
                                <Form.Item
                                    name="vendor_identification"
                                    label={t("attributeSet.vendorIdentification")}
                                    rules={[{ required: true, message: t("attributeSet.pleaseEnterVendorIdentification") }]}
                                >
                                    <Input data-testid="vendor-identification-input" />
                                </Form.Item>
                                <Form.Item
                                    name="vendor_attribute_name"
                                    label={t("attributeSet.vendorAttributeName")}
                                    rules={[{ required: true, message: t("attributeSet.pleaseEnterVendorAttributeName") }]}
                                >
                                    <Input data-testid="vendor-attribute-name-input" />
                                </Form.Item>
                                <Form.Item name="vendor_attribute_type" label={t("attributeSet.vendorAttributeType")} initialValue="text">
                                    <Select data-testid="vendor-attribute-type-select">
                                        {VENDOR_ATTRIBUTE_TYPES.map((type) => (
                                            <Option key={type} value={type}>
                                                {type}
                                            </Option>
                                        ))}
                                    </Select>
                                </Form.Item>
                                <Form.Item
                                    name="attribute_value"
                                    label={t("attributeValueInput.attributeValue")}
                                    help={t("attributeSet.vendorAttributeValueHelp")}
                                    rules={[{ required: true, message: t("attributeValueInput.pleaseEnterAttributeValue") }]}
                                >
                                    <Input data-testid="vendor-attribute-value-input" />
                                </Form.Item>
                            </>
                        ) : (
                            <AttributeValueInput selectedAttributeName={selectedAttributeName} cryptoAlgorithms={cryptoAlgorithms} />
                        )}
                        <VendorAttributeFields label={t("vendorAttributes.setLabel")} help={t("vendorAttributes.setHelp")} />
                    </Card>

                    <Form.Item>
                        <Button
                            type="primary"
                            htmlType="submit"
                            loading={isLoading}
                            className="w-full text-white font-medium"
                            data-testid="submit-btn"
                        >
                            {t("attributeSet.submit")}
                        </Button>
                    </Form.Item>
                </Space>
            </Form>
            {res && (
                <Card>
                    <div ref={responseRef} data-testid="response-output">
                        {res}
                    </div>
                </Card>
            )}
        </div>
    );
};

export default AttributeSetForm;
