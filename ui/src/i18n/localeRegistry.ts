import type { Locale as AntdLocale } from "antd/es/locale";
import enUS from "antd/locale/en_US";
import frFR from "antd/locale/fr_FR";
import "dayjs/locale/fr";
import type { ResourceKey } from "i18next";

import actionsEn from "./locales/en/actions.json";
import commonEn from "./locales/en/common.json";
import layoutEn from "./locales/en/layout.json";
import locateEn from "./locales/en/locate.json";
import menuEn from "./locales/en/menu.json";

import actionsFr from "./locales/fr/actions.json";
import commonFr from "./locales/fr/common.json";
import layoutFr from "./locales/fr/layout.json";
import locateFr from "./locales/fr/locate.json";
import menuFr from "./locales/fr/menu.json";

export const LOCALE_NAMESPACES = ["common", "menu", "layout", "locate", "actions"] as const;

type LocaleResources = Record<(typeof LOCALE_NAMESPACES)[number], ResourceKey>;

export interface LocaleBundle {
    antdLocale: AntdLocale;
    dayjsLocale: string;
    resources: LocaleResources;
}

interface BaseLocaleDefinition {
    label: string;
    /** Matches browser/detected language tags (e.g. "zh-TW") onto this locale. */
    matches: (lng: string) => boolean;
}

interface EagerLocaleDefinition extends BaseLocaleDefinition {
    eager: true;
    bundle: LocaleBundle;
}

interface LazyLocaleDefinition extends BaseLocaleDefinition {
    eager: false;
    load: () => Promise<LocaleBundle>;
}

type LocaleDefinition = EagerLocaleDefinition | LazyLocaleDefinition;

/** Matches a BCP-47 / POSIX language tag by exact primary subtag (e.g. "de", "de-DE", "de_CH", not "del"). */
const matchesPrimarySubtag = (lng: string, subtag: string): boolean => {
    const lower = lng.toLowerCase();
    return lower === subtag || lower.startsWith(`${subtag}-`) || lower.startsWith(`${subtag}_`);
};

/**
 * Single source of truth for every locale the UI ships.
 * English and French stay in the main bundle; every other locale is split into its own
 * Vite chunk (JSON namespaces + Ant Design locale + dayjs locale) and loaded on demand.
 */
export const LOCALE_REGISTRY = {
    en: {
        label: "🇺🇸 English",
        eager: true,
        matches: (lng) => matchesPrimarySubtag(lng, "en"),
        bundle: {
            antdLocale: enUS,
            dayjsLocale: "en",
            resources: {
                common: commonEn,
                menu: menuEn,
                layout: layoutEn,
                locate: locateEn,
                actions: actionsEn,
            },
        },
    },
    fr: {
        label: "🇫🇷 Français",
        eager: true,
        matches: (lng) => matchesPrimarySubtag(lng, "fr"),
        bundle: {
            antdLocale: frFR,
            dayjsLocale: "fr",
            resources: {
                common: commonFr,
                menu: menuFr,
                layout: layoutFr,
                locate: locateFr,
                actions: actionsFr,
            },
        },
    },
    "zh-CN": {
        label: "🇨🇳 中文",
        eager: false,
        matches: (lng) => matchesPrimarySubtag(lng, "zh"),
        load: () => import("./locales/zh-CN/bundle").then((m) => m.localeBundle),
    },
    ja: {
        label: "🇯🇵 日本語",
        eager: false,
        matches: (lng) => matchesPrimarySubtag(lng, "ja"),
        load: () => import("./locales/ja/bundle").then((m) => m.localeBundle),
    },
    de: {
        label: "🇩🇪 Deutsch",
        eager: false,
        matches: (lng) => matchesPrimarySubtag(lng, "de"),
        load: () => import("./locales/de/bundle").then((m) => m.localeBundle),
    },
    es: {
        label: "🇪🇸 Español",
        eager: false,
        matches: (lng) => matchesPrimarySubtag(lng, "es"),
        load: () => import("./locales/es/bundle").then((m) => m.localeBundle),
    },
} as const satisfies Record<string, LocaleDefinition>;

export const SUPPORTED_LOCALES = Object.keys(LOCALE_REGISTRY) as SupportedLocale[];
export type SupportedLocale = keyof typeof LOCALE_REGISTRY;
