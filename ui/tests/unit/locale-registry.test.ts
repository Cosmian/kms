import i18n from "i18next";
import { describe, expect, test, vi } from "vitest";

import { changeAppLocale, ensureLocaleLoaded, getActiveLocale, isLocaleLoaded, resolveSupportedLocale } from "../../src/i18n";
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
});

describe("ja, de, and es registry entries", () => {
    test("binds the Japanese label, antd and dayjs locales on demand", async () => {
        expect(SUPPORTED_LOCALES).toContain("ja");
        expect(LOCALE_REGISTRY.ja.label).toBe("🇯🇵 日本語");
        expect(LOCALE_REGISTRY.ja.eager).toBe(false);
        const bundle = await ensureLocaleLoaded("ja");
        expect(bundle.antdLocale.locale).toBe("ja");
        expect(bundle.dayjsLocale).toBe("ja");
    });

    test("binds the German label, antd and dayjs locales on demand", async () => {
        expect(SUPPORTED_LOCALES).toContain("de");
        expect(LOCALE_REGISTRY.de.label).toBe("🇩🇪 Deutsch");
        expect(LOCALE_REGISTRY.de.eager).toBe(false);
        const bundle = await ensureLocaleLoaded("de");
        expect(bundle.antdLocale.locale).toBe("de");
        expect(bundle.dayjsLocale).toBe("de");
    });

    test("binds the Spanish label, antd and dayjs locales on demand", async () => {
        expect(SUPPORTED_LOCALES).toContain("es");
        expect(LOCALE_REGISTRY.es.label).toBe("🇪🇸 Español");
        expect(LOCALE_REGISTRY.es.eager).toBe(false);
        const bundle = await ensureLocaleLoaded("es");
        expect(bundle.antdLocale.locale).toBe("es");
        expect(bundle.dayjsLocale).toBe("es");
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

    test("de keeps the en {{variables}}, translates every English phrase, and preserves plural forms", async () => {
        const [en, de] = await Promise.all([flatResources("en"), flatResources("de")]);
        const untranslated = "actions.certificateGenerateCsr.hsmKeyIdPlaceholder";
        const variables = (text: string) => [...new Set(text.match(/\{\{[^}]+\}\}/g) ?? [])].sort();
        for (const [key, value] of de) {
            const source = en.get(key) ?? "";
            expect(variables(value), key).toEqual(variables(source));
            if (key !== untranslated && /[a-z]{3,} [a-z]{3,}/.test(source)) {
                expect(value, key).not.toBe(source);
            }
        }
        expect(de.get("locate.objectsLocated_one")).toMatch(/\{\{count\}\}/);
        expect(de.get("locate.objectsLocated_other")).toMatch(/\{\{count\}\}/);
    });

    test("es keeps the en {{variables}}, translates every English phrase, and preserves plural forms", async () => {
        const [en, es] = await Promise.all([flatResources("en"), flatResources("es")]);
        const untranslated = "actions.certificateGenerateCsr.hsmKeyIdPlaceholder";
        const variables = (text: string) => [...new Set(text.match(/\{\{[^}]+\}\}/g) ?? [])].sort();
        for (const [key, value] of es) {
            const source = en.get(key) ?? "";
            expect(variables(value), key).toEqual(variables(source));
            if (key !== untranslated && /[a-z]{3,} [a-z]{3,}/.test(source)) {
                expect(value, key).not.toBe(source);
            }
        }
        expect(es.get("locate.objectsLocated_one")).toMatch(/\{\{count\}\}/);
        expect(es.get("locate.objectsLocated_other")).toMatch(/\{\{count\}\}/);
    });

    test("ja keeps both plural forms of objectsLocated", async () => {
        const ja = await flatResources("ja");
        expect(ja.get("locate.objectsLocated_one")).toMatch(/\{\{count\}\}/);
        expect(ja.get("locate.objectsLocated_other")).toMatch(/\{\{count\}\}/);
    });
});
