import { describe, expect, test } from "vitest";

import { resolveSupportedLocale } from "../../src/i18n";
import { LOCALE_REGISTRY, SUPPORTED_LOCALES } from "../../src/i18n/localeRegistry";

type Bundle = { [key: string]: string | Bundle };

const flatten = (bundle: Bundle, prefix = ""): [string, string][] =>
    Object.entries(bundle).flatMap(([key, value]) =>
        typeof value === "string" ? [[prefix + key, value] as [string, string]] : flatten(value, `${prefix}${key}.`),
    );

const flatResources = (locale: keyof typeof LOCALE_REGISTRY): Map<string, string> =>
    new Map(flatten(LOCALE_REGISTRY[locale].resources as unknown as Bundle));

describe("resolveSupportedLocale", () => {
    test.each([
        ["ja-JP", "ja"],
        ["ja", "ja"],
        ["JA-jp", "ja"],
        ["zh-TW", "zh-CN"],
        ["fr-CA", "fr"],
        ["en-US", "en"],
        ["ko-KR", "en"],
        ["j", "en"],
        ["", "en"],
    ])("%j resolves to %s", (tag, expected) => {
        expect(resolveSupportedLocale(tag)).toBe(expected);
    });
});

describe("ja registry entry", () => {
    test("binds the Japanese label, antd and dayjs locales", () => {
        expect(SUPPORTED_LOCALES).toContain("ja");
        expect(LOCALE_REGISTRY.ja.label).toBe("🇯🇵 日本語");
        expect(LOCALE_REGISTRY.ja.antdLocale.locale).toBe("ja");
        expect(LOCALE_REGISTRY.ja.dayjsLocale).toBe("ja");
    });
});

describe("locale bundles", () => {
    const en = flatResources("en");

    test.each(SUPPORTED_LOCALES.filter((locale) => locale !== "en"))("%s has exactly the en keys", (locale) => {
        expect([...flatResources(locale).keys()].sort()).toEqual([...en.keys()].sort());
    });

    test("ja keeps the en {{variables}} and translates every English phrase", () => {
        // HSM key syntax placeholder, intentionally kept verbatim.
        const untranslated = "actions.certificateGenerateCsr.hsmKeyIdPlaceholder";
        const variables = (text: string) => [...new Set(text.match(/\{\{[^}]+\}\}/g) ?? [])].sort();
        for (const [key, value] of flatResources("ja")) {
            const source = en.get(key) ?? "";
            expect(variables(value), key).toEqual(variables(source));
            if (key !== untranslated && /[a-z]{3,} [a-z]{3,}/.test(source)) expect(value, key).toMatch(/[\u3040-\u30ff\u3400-\u9fff]/);
        }
    });

    test("ja keeps both plural forms of objectsLocated", () => {
        const ja = flatResources("ja");
        expect(ja.get("locate.objectsLocated_one")).toMatch(/\{\{count\}\}/);
        expect(ja.get("locate.objectsLocated_other")).toMatch(/\{\{count\}\}/);
    });
});
