import { DatePicker, Form } from "antd";
import React from "react";
import { useTranslation } from "react-i18next";

/** Optional activation / deactivation dates of an object being created (form fields `activationDate`, `deactivationDate`). */
const ValidityDateFields: React.FC = () => {
    const { t } = useTranslation("actions");
    return (
        <>
            <Form.Item name="activationDate" label={t("validityDates.activationDate")} help={t("validityDates.activationDateHelp")}>
                <DatePicker showTime className="w-[260px]" />
            </Form.Item>
            <Form.Item name="deactivationDate" label={t("validityDates.deactivationDate")} help={t("validityDates.deactivationDateHelp")}>
                <DatePicker showTime className="w-[260px]" />
            </Form.Item>
        </>
    );
};

export default ValidityDateFields;
