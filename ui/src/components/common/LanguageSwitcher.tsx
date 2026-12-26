import { Select } from "antd";
import React from "react";
import { useTranslation } from "react-i18next";

import { SUPPORTED_LOCALES, SupportedLocale } from "../../i18n";
import { LOCALE_REGISTRY } from "../../i18n/localeRegistry";

const localeOptions: { value: SupportedLocale; label: string }[] = SUPPORTED_LOCALES.map((value) => ({
    value,
    label: LOCALE_REGISTRY[value].label,
}));

/**
 * Preferences popover language switcher. Persists the selection via i18next-browser-
 * languagedetector (localStorage key "locale").
 */
const LanguageSwitcher: React.FC = () => {
    const { t, i18n } = useTranslation("layout");
    const current = SUPPORTED_LOCALES.includes(i18n.language as SupportedLocale) ? (i18n.language as SupportedLocale) : "en";

    const handleChange = (value: SupportedLocale) => {
        void i18n.changeLanguage(value);
    };

    return (
        <Select
            value={current}
            onChange={handleChange}
            options={localeOptions}
            size="middle"
            variant="outlined"
            className="w-full"
            popupMatchSelectWidth={false}
            // Inside the Preferences popover, so a click in the list does not close the popover.
            getPopupContainer={(node) => node.parentElement ?? document.body}
            data-testid="language-switcher"
            aria-label={t("header.language")}
        />
    );
};

export default LanguageSwitcher;
