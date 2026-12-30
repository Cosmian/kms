import { Select } from "antd";
import React, { useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { SUPPORTED_LOCALES, SupportedLocale, changeAppLocale, getActiveLocale, isLocaleLoaded } from "../../i18n";
import { LOCALE_REGISTRY } from "../../i18n/localeRegistry";

const localeOptions: { value: SupportedLocale; label: string }[] = SUPPORTED_LOCALES.map((value) => ({
    value,
    label: LOCALE_REGISTRY[value].label,
}));

/**
 * Preferences popover language switcher. Loads lazy locale chunks on demand and persists
 * the selection via i18next-browser-languagedetector (localStorage key "locale").
 */
const LanguageSwitcher: React.FC = () => {
    const { t, i18n } = useTranslation("layout");
    const [loading, setLoading] = useState(false);
    const pendingLoads = useRef(0);
    const current = getActiveLocale(i18n.language);

    const handleChange = (value: SupportedLocale) => {
        if (isLocaleLoaded(value)) {
            void changeAppLocale(value);
            return;
        }
        pendingLoads.current += 1;
        setLoading(true);
        void changeAppLocale(value).finally(() => {
            pendingLoads.current -= 1;
            if (pendingLoads.current === 0) {
                setLoading(false);
            }
        });
    };

    return (
        <Select
            value={current}
            loading={loading}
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
