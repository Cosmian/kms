import dayjs from "dayjs";
import i18n from "i18next";
import LanguageDetector from "i18next-browser-languagedetector";
import { initReactI18next } from "react-i18next";

import { LOCALE_NAMESPACES, LOCALE_REGISTRY, SUPPORTED_LOCALES, type LocaleBundle, type SupportedLocale } from "./localeRegistry";

export { SUPPORTED_LOCALES };
export type { SupportedLocale };

/** localStorage key used to persist the user-selected language (mirrors "darkMode"). */
const LOCALE_STORAGE_KEY = "locale";

const loadedBundles = new Map<SupportedLocale, LocaleBundle>();
const inFlightBundles = new Map<SupportedLocale, Promise<LocaleBundle>>();

for (const locale of SUPPORTED_LOCALES) {
    const entry = LOCALE_REGISTRY[locale];
    if (entry.eager) {
        loadedBundles.set(locale, entry.bundle);
    }
}

const isSupportedLocale = (lng: string): lng is SupportedLocale => SUPPORTED_LOCALES.includes(lng as SupportedLocale);

/** Maps a tag to its matching shipped locale, or undefined when none matches. */
export const matchSupportedLocale = (lng: string): SupportedLocale | undefined =>
    SUPPORTED_LOCALES.find((locale) => LOCALE_REGISTRY[locale].matches(lng));

/** Resolves any detected/browser language tag to one of our supported locales, defaulting to "en". */
export const resolveSupportedLocale = (lng: string): SupportedLocale => matchSupportedLocale(lng) ?? "en";

export const isLocaleLoaded = (locale: SupportedLocale): boolean => loadedBundles.has(locale);

export const getLoadedLocaleBundle = (locale: SupportedLocale): LocaleBundle | undefined => loadedBundles.get(locale);

/** Effective UI locale: falls back to "en" while a lazy locale chunk has not finished loading or failed. */
export const getActiveLocale = (language = i18n.language): SupportedLocale =>
    isSupportedLocale(language) && loadedBundles.has(language) ? language : "en";

const registerLocaleResources = (locale: SupportedLocale, bundle: LocaleBundle): void => {
    for (const ns of LOCALE_NAMESPACES) {
        if (!i18n.hasResourceBundle(locale, ns)) {
            i18n.addResourceBundle(locale, ns, bundle.resources[ns], true, true, { silent: true });
        }
    }
};

/**
 * Loads a locale's chunk on demand (no-op when already in memory) and registers its
 * five i18next namespaces. Concurrent requests for the same locale share one import().
 */
export const ensureLocaleLoaded = (locale: SupportedLocale): Promise<LocaleBundle> => {
    const existing = loadedBundles.get(locale);
    if (existing) {
        registerLocaleResources(locale, existing);
        return Promise.resolve(existing);
    }

    const pending = inFlightBundles.get(locale);
    if (pending) {
        return pending;
    }

    const entry = LOCALE_REGISTRY[locale];
    const request = (entry.eager ? Promise.resolve(entry.bundle) : entry.load())
        .then((bundle) => {
            loadedBundles.set(locale, bundle);
            registerLocaleResources(locale, bundle);
            return bundle;
        })
        .finally(() => {
            inFlightBundles.delete(locale);
        });

    inFlightBundles.set(locale, request);
    return request;
};

let latestSwitchRequest = 0;

interface ChangeLocaleOptions {
    /** Persist the selection to localStorage (true for user choices, false for automatic startup detection). */
    persist?: boolean;
}

/**
 * Loads the target locale chunk (if needed) and switches the UI in place without reloading
 * the page. Out-of-order completions from earlier clicks are ignored, and failed chunk loads
 * leave the current language and stored preference untouched.
 */
export async function changeAppLocale(locale: SupportedLocale, options?: ChangeLocaleOptions): Promise<boolean> {
    const requestId = ++latestSwitchRequest;
    let bundle: LocaleBundle;
    try {
        bundle = await ensureLocaleLoaded(locale);
    } catch (error) {
        console.error(`Failed to load locale bundle "${locale}":`, error);
        return false;
    }
    if (requestId !== latestSwitchRequest) {
        return false;
    }
    await i18n.changeLanguage(locale);
    dayjs.locale(bundle.dayjsLocale);
    if (typeof document !== "undefined") {
        document.documentElement.lang = locale;
    }
    if (options?.persist ?? true) {
        persistLocalePreference(locale);
    }
    return true;
}

/**
 * Preloads the detected startup locale before React mounts so browsers configured for a
 * lazy-loaded language (e.g. "ja-JP") render localized strings and Ant Design labels on
 * the very first paint, without overwriting localStorage when falling back to English.
 */
export async function initActiveLocale(): Promise<void> {
    await changeAppLocale(initialDetectedLocale, { persist: false });
}

const initialResources = Object.fromEntries([...loadedBundles.entries()].map(([locale, bundle]) => [locale, bundle.resources]));

const persistLocalePreference = (locale: SupportedLocale): void => {
    try {
        window.localStorage?.setItem(LOCALE_STORAGE_KEY, locale);
    } catch {
        // Ignore storage quota or sandbox errors; the in-memory switch still succeeds.
    }
};

i18n.use(LanguageDetector)
    .use(initReactI18next)
    .init({
        resources: initialResources,
        partialBundledLanguages: true,
        fallbackLng: "en",
        supportedLngs: [...SUPPORTED_LOCALES],
        load: "all",
        detection: {
            // Prefer an explicit user choice, then the browser language.
            // Persistence is handled best-effort in changeAppLocale after a bundle loads.
            order: ["localStorage", "navigator"],
            caches: [],
            lookupLocalStorage: LOCALE_STORAGE_KEY,
            // Normalise matching tags to our bundle keys while leaving unsupported tags untouched
            // so multi-language browsers (e.g. ["ca-ES", "es-ES"]) continue to the next entry.
            convertDetectedLanguage: (lng: string) => matchSupportedLocale(lng) ?? lng,
        },
        interpolation: {
            // React already escapes values; i18next must not double-escape.
            escapeValue: false,
        },
        returnNull: false,
    });

const initialDetectedLocale: SupportedLocale = isSupportedLocale(i18n.language) ? i18n.language : "en";
if (!loadedBundles.has(initialDetectedLocale)) {
    // Keep i18n.language aligned with a loaded bundle until initActiveLocale() loads the chunk.
    void i18n.changeLanguage("en");
}
