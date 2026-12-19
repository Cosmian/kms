import { Form, Select } from "antd";
import React from "react";
import { useTranslation } from "react-i18next";

/** Optional custom (vendor) attributes of an object being created or modified (form field `vendorAttributes`, each `VENDOR:NAME=[TYPE:]VALUE`). */
const VendorAttributeFields: React.FC<{ label?: string; help?: string }> = ({ label, help }) => {
    const { t } = useTranslation("actions");
    return (
        <Form.Item name="vendorAttributes" label={label ?? t("vendorAttributes.label")} extra={help ?? t("vendorAttributes.help")}>
            <Select
                mode="tags"
                open={false}
                suffixIcon={null}
                tokenSeparators={[]}
                placeholder={t("vendorAttributes.placeholder")}
                data-testid="vendor-attributes"
            />
        </Form.Item>
    );
};

export default VendorAttributeFields;
