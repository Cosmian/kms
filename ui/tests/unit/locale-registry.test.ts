import i18n from "i18next";
import LanguageDetector from "i18next-browser-languagedetector";
import { describe, expect, test, vi } from "vitest";

import {
    changeAppLocale,
    ensureLocaleLoaded,
    getActiveLocale,
    isLocaleLoaded,
    matchSupportedLocale,
    resolveSupportedLocale,
} from "../../src/i18n";
import { LOCALE_REGISTRY, SUPPORTED_LOCALES, type LocaleBundle } from "../../src/i18n/localeRegistry";

type Bundle = { [key: string]: string | Bundle };

const flatten = (bundle: Bundle, prefix = ""): [string, string][] =>
    Object.entries(bundle).flatMap(([key, value]) =>
        typeof value === "string" ? [[prefix + key, value] as [string, string]] : flatten(value, `${prefix}${key}.`),
    );

const flatResources = async (locale: keyof typeof LOCALE_REGISTRY): Promise<Map<string, string>> => {
    const bundle = await ensureLocaleLoaded(locale);
    return new Map(flatten(bundle.resources as unknown as Bundle));
};

describe("lazy locale loading", () => {
    test("bundles only en and fr eagerly at startup", () => {
        expect(isLocaleLoaded("en")).toBe(true);
        expect(isLocaleLoaded("fr")).toBe(true);
        for (const locale of SUPPORTED_LOCALES) {
            if (locale !== "en" && locale !== "fr") {
                expect(isLocaleLoaded(locale), locale).toBe(false);
            }
        }
    });

    test("keeps active locale unchanged when a lazy chunk fails and succeeds on retry", async () => {
        await changeAppLocale("en");
        const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
        const loadSpy = vi.spyOn(LOCALE_REGISTRY["zh-CN"], "load").mockRejectedValueOnce(new Error("network offline"));

        expect(await changeAppLocale("zh-CN")).toBe(false);
        expect(isLocaleLoaded("zh-CN")).toBe(false);
        expect(getActiveLocale()).toBe("en");
        expect(i18n.language).toBe("en");

        loadSpy.mockRestore();
        errSpy.mockRestore();

        expect(await changeAppLocale("zh-CN")).toBe(true);
        expect(isLocaleLoaded("zh-CN")).toBe(true);
        expect(getActiveLocale()).toBe("zh-CN");
        await changeAppLocale("en");
    });

    test("ignores a slower earlier switch when a newer locale switch finishes first", async () => {
        await changeAppLocale("en");
        let resolveSlowJa!: (bundle: LocaleBundle) => void;
        const realJaLoad = LOCALE_REGISTRY.ja.load;
        const loadSpy = vi.spyOn(LOCALE_REGISTRY.ja, "load").mockImplementationOnce(
            () =>
                new Promise<LocaleBundle>((resolve) => {
                    resolveSlowJa = resolve;
                }),
        );

        const slowJaSwitch = changeAppLocale("ja");
        const fastFrSwitch = await changeAppLocale("fr");
        expect(fastFrSwitch).toBe(true);
        expect(getActiveLocale()).toBe("fr");

        resolveSlowJa(await realJaLoad());
        expect(await slowJaSwitch).toBe(false);
        expect(getActiveLocale()).toBe("fr");
        expect(i18n.language).toBe("fr");

        loadSpy.mockRestore();
        await changeAppLocale("en");
    });

    test("commits in-memory locale switch even when localStorage.setItem throws", async () => {
        await changeAppLocale("en");
        const setSpy = vi.spyOn(window.localStorage, "setItem").mockImplementation(() => {
            throw new DOMException("Quota exceeded", "QuotaExceededError");
        });

        expect(await changeAppLocale("fr")).toBe(true);
        expect(getActiveLocale()).toBe("fr");
        expect(i18n.language).toBe("fr");

        setSpy.mockRestore();
        await changeAppLocale("en");
    });
});

describe("resolveSupportedLocale", () => {
    test.each([
        ["es-ES", "es"],
        ["es-MX", "es"],
        ["es-419", "es"],
        ["es", "es"],
        ["ES-es", "es"],
        ["de-DE", "de"],
        ["de-AT", "de"],
        ["de-CH", "de"],
        ["de", "de"],
        ["DE-de", "de"],
        ["ja-JP", "ja"],
        ["ja", "ja"],
        ["JA-jp", "ja"],
        ["zh-TW", "zh-CN"],
        ["fr-CA", "fr"],
        ["en-US", "en"],
        ["ko-KR", "en"],
        ["est", "en"],
        ["del", "en"],
        ["e", "en"],
        ["d", "en"],
        ["j", "en"],
        ["", "en"],
    ])("%j resolves to %s", (tag, expected) => {
        expect(resolveSupportedLocale(tag)).toBe(expected);
    });
    test("falls through unsupported regional tags in navigator.languages to reach Spanish", async () => {
        const navSpy = vi.spyOn(window.navigator, "languages", "get").mockReturnValue(["ca-ES", "es-ES", "en-US"]);
        const getSpy = vi.spyOn(window.localStorage, "getItem").mockReturnValue(null);

        const probe = i18n.createInstance();
        await probe.use(LanguageDetector).init({
            resources: { en: { common: {} }, es: { common: {} } },
            fallbackLng: "en",
            supportedLngs: [...SUPPORTED_LOCALES],
            load: "all",
            detection: {
                order: ["localStorage", "navigator"],
                caches: [],
                convertDetectedLanguage: (lng: string) => matchSupportedLocale(lng) ?? lng,
            },
        });
        expect(probe.language).toBe("es");

        navSpy.mockRestore();
        getSpy.mockRestore();
    });
});

describe("lazy locale registry entries", () => {
    test.each([
        ["ja", "🇯🇵 日本語", "ja", "ja"],
        ["de", "🇩🇪 Deutsch", "de", "de"],
        ["es", "🇪🇸 Español", "es", "es"],
    ] as const)("%s binds %s plus antd and dayjs locales on demand", async (locale, label, antdCode, dayjsCode) => {
        expect(SUPPORTED_LOCALES).toContain(locale);
        expect(LOCALE_REGISTRY[locale].label).toBe(label);
        expect(LOCALE_REGISTRY[locale].eager).toBe(false);
        const bundle = await ensureLocaleLoaded(locale);
        expect(bundle.antdLocale.locale).toBe(antdCode);
        expect(bundle.dayjsLocale).toBe(dayjsCode);
    });
});

describe("locale bundles", () => {
    test.each(SUPPORTED_LOCALES.filter((locale) => locale !== "en"))("%s has exactly the en keys", async (locale) => {
        const [en, target] = await Promise.all([flatResources("en"), flatResources(locale)]);
        expect([...target.keys()].sort()).toEqual([...en.keys()].sort());
    });

    test("ja keeps the en {{variables}} and translates every English phrase", async () => {
        const [en, ja] = await Promise.all([flatResources("en"), flatResources("ja")]);
        // HSM key syntax placeholder, intentionally kept verbatim.
        const untranslated = "actions.certificateGenerateCsr.hsmKeyIdPlaceholder";
        const variables = (text: string) => [...new Set(text.match(/\{\{[^}]+\}\}/g) ?? [])].sort();
        for (const [key, value] of ja) {
            const source = en.get(key) ?? "";
            expect(variables(value), key).toEqual(variables(source));
            if (key !== untranslated && /[a-z]{3,} [a-z]{3,}/.test(source)) expect(value, key).toMatch(/[\u3040-\u30ff\u3400-\u9fff]/);
        }
    });

    test.each(["de", "es"] as const)(
        "%s keeps the en {{variables}}, translates every English phrase, and preserves plural forms",
        async (locale) => {
            const [en, target] = await Promise.all([flatResources("en"), flatResources(locale)]);
            const untranslated = "actions.certificateGenerateCsr.hsmKeyIdPlaceholder";
            const variables = (text: string) => [...new Set(text.match(/\{\{[^}]+\}\}/g) ?? [])].sort();
            for (const [key, value] of target) {
                const source = en.get(key) ?? "";
                expect(variables(value), key).toEqual(variables(source));
                if (key !== untranslated && /[a-z]{3,} [a-z]{3,}/.test(source)) {
                    expect(value, key).not.toBe(source);
                }
            }
            expect(target.get("locate.objectsLocated_one")).toMatch(/\{\{count\}\}/);
            expect(target.get("locate.objectsLocated_other")).toMatch(/\{\{count\}\}/);
        },
    );

    test("ja keeps both plural forms of objectsLocated", async () => {
        const ja = await flatResources("ja");
        expect(ja.get("locate.objectsLocated_one")).toMatch(/\{\{count\}\}/);
        expect(ja.get("locate.objectsLocated_other")).toMatch(/\{\{count\}\}/);
    });
});
