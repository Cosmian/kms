import dayjs from "dayjs";
import { useEffect } from "react";
import { useTranslation } from "react-i18next";

import { getActiveLocale, getLoadedLocaleBundle } from "./index";
import { LOCALE_REGISTRY } from "./localeRegistry";

/**
 * React hook that tracks the active i18n language and exposes the Ant Design locale
 * object for <ConfigProvider locale={...}>, while keeping <html lang="..."> and dayjs
 * in sync with the loaded locale bundle.
 */
export function useAppLocale() {
    const { i18n } = useTranslation();
    const current = getActiveLocale(i18n.language);
    const { antdLocale, dayjsLocale } = getLoadedLocaleBundle(current) ?? LOCALE_REGISTRY.en.bundle;

    useEffect(() => {
        document.documentElement.lang = current;
        dayjs.locale(dayjsLocale);
    }, [current, dayjsLocale]);

    return { antdLocale };
}
