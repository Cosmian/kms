import { DatePicker, Form } from "antd";
import React from "react";
import { useTranslation } from "react-i18next";

/** Optional activation / deactivation dates of an object being created (form fields `activationDate`, `deactivationDate`). */
const ValidityDateFields: React.FC = () => {
    const { t } = useTranslation("actions");
    return (
        <>
            <Form.Item name="activationDate" label={t("validityDates.activationDate")} extra={t("validityDates.activationDateHelp")}>
                <DatePicker showTime className="w-[260px] max-w-full" data-testid="activation-date" />
            </Form.Item>
            <Form.Item name="deactivationDate" label={t("validityDates.deactivationDate")} extra={t("validityDates.deactivationDateHelp")}>
                <DatePicker showTime className="w-[260px] max-w-full" data-testid="deactivation-date" />
            </Form.Item>
        </>
    );
};

export default ValidityDateFields;
