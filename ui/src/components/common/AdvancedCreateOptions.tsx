import { Collapse } from "antd";
import React from "react";
import { useTranslation } from "react-i18next";

interface AdvancedCreateOptionsProps {
    children: React.ReactNode;
}

/**
 * Collapses rare KMIP creation and rotation attributes behind a single disclosure.
 * `forceRender: true` keeps child `Form.Item` controls mounted so initial values are preserved on submit.
 */
const AdvancedCreateOptions: React.FC<AdvancedCreateOptionsProps> = ({ children }) => {
    const { t } = useTranslation("common");
    return (
        <Collapse
            ghost
            size="small"
            className="-mx-3"
            items={[
                {
                    key: "advanced",
                    forceRender: true,
                    label: (
                        <span data-testid="advanced-options-toggle" className="font-medium">
                            {t("advancedOptions")}
                        </span>
                    ),
                    children: <div className="pt-2">{children}</div>,
                },
            ]}
        />
    );
};

export default AdvancedCreateOptions;
