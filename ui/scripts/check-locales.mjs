import { existsSync, readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const uiRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const localesRoot = path.join(uiRoot, "src", "i18n", "locales");
const registryPath = path.join(uiRoot, "src", "i18n", "localeRegistry.ts");

const NAMESPACES = ["common", "menu", "layout", "locate", "actions"];
const EAGER_LOCALES = new Set(["en", "fr"]);
// Keys where English stores an indefinite article ("a"/"an") that other languages intentionally leave empty.
const ALLOWED_EMPTY_KEY_RE = /^objects(?:Revoke|Destroy|Activate)\.type(?:Certificate|SecretData|OpaqueObject|Generic)$/;
const ALLOWED_OMITTED_VARS = new Set(["zh-CN:actions.keysExport.intro"]);

const VAR_RE = /\{\{[^}]+\}\}/g;
const CLOSE_TAG_RE = /<\/([a-zA-Z0-9]+)\s*>/g;
const SELF_CLOSE_TAG_RE = /<([a-zA-Z0-9]+)(?:\s[^>]*)?\/>/g;
const CURLY_QUOTE_RE = /[\u2018\u2019\u201c\u201d\u201e\u201f]/;
const KNOWN_HTML_TAGS = new Set(["a", "b", "br", "code", "em", "i", "li", "ol", "p", "span", "strong", "sub", "sup", "u", "ul"]);

/**
 * Extracts and validates balanced <Trans> HTML tags while ignoring plain angle-bracket
 * placeholders like `hsm::<model>::<slot>::<id>`.
 */
function parseTransTags(text, trackedTags) {
    const stack = [];
    const tags = [];
    const tokenRe = /<(\/?)([a-zA-Z0-9]+)(?:\s[^<>]*?)?(\/?)>/g;
    for (const match of text.matchAll(tokenRe)) {
        const [, slash, name, selfClose] = match;
        if (!trackedTags.has(name)) continue;
        if (slash && selfClose) {
            return { error: `malformed tag ${match[0]}` };
        }
        if (selfClose || name === "br") {
            tags.push(`<${name}/>`);
        } else if (slash) {
            const top = stack.pop();
            if (top !== name) {
                return { error: `unexpected closing </${name}> (open: ${top ?? "none"})` };
            }
            tags.push(`<${name}>`);
        } else {
            stack.push(name);
        }
    }
    if (stack.length > 0) {
        return { error: `unclosed <${stack.join(">, <")}>` };
    }
    return { tags: tags.sort() };
}

function flatten(obj, prefix = "") {
    const entries = [];
    for (const [key, value] of Object.entries(obj)) {
        const fullKey = prefix ? `${prefix}.${key}` : key;
        if (value !== null && typeof value === "object" && !Array.isArray(value)) {
            entries.push(...flatten(value, fullKey));
        } else {
            entries.push([fullKey, value]);
        }
    }
    return entries;
}

function parseRegisteredLocales() {
    const source = readFileSync(registryPath, "utf8");
    const blockMatch = source.match(/export const LOCALE_REGISTRY\s*=\s*\{([\s\S]*?)\}\s*as const/);
    if (!blockMatch) {
        throw new Error(`Could not locate LOCALE_REGISTRY in ${registryPath}`);
    }
    const locales = [];
    for (const match of blockMatch[1].matchAll(/^\s{4}(?:"([^"]+)"|([a-zA-Z0-9_-]+))\s*:\s*\{/gm)) {
        locales.push(match[1] ?? match[2]);
    }
    return locales;
}

const errors = [];
const registered = parseRegisteredLocales();
const dirs = readdirSync(localesRoot, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort();

for (const dir of dirs) {
    if (!registered.includes(dir)) {
        errors.push(`Locale folder "locales/${dir}" is not registered in LOCALE_REGISTRY`);
    }
}
for (const locale of registered) {
    const localeDir = path.join(localesRoot, locale);
    if (!existsSync(localeDir)) {
        errors.push(`Registered locale "${locale}" has no folder at locales/${locale}`);
        continue;
    }
    if (!EAGER_LOCALES.has(locale) && !existsSync(path.join(localeDir, "bundle.ts"))) {
        errors.push(`Lazy locale "${locale}" is missing locales/${locale}/bundle.ts`);
    }
}

const enByNs = new Map();
for (const ns of NAMESPACES) {
    const filePath = path.join(localesRoot, "en", `${ns}.json`);
    enByNs.set(ns, new Map(flatten(JSON.parse(readFileSync(filePath, "utf8")))));
}

for (const locale of registered) {
    for (const ns of NAMESPACES) {
        const filePath = path.join(localesRoot, locale, `${ns}.json`);
        if (!existsSync(filePath)) {
            errors.push(`Missing ${locale}/${ns}.json`);
            continue;
        }
        let parsed;
        try {
            parsed = JSON.parse(readFileSync(filePath, "utf8"));
        } catch (err) {
            errors.push(`Invalid JSON in ${locale}/${ns}.json: ${err.message}`);
            continue;
        }

        const entries = new Map(flatten(parsed));
        for (const [key, value] of entries) {
            if (typeof value !== "string") {
                errors.push(`${locale}/${ns}.json -> ${key}: expected string value, got ${typeof value}`);
                continue;
            }
            if (CURLY_QUOTE_RE.test(value)) {
                errors.push(`${locale}/${ns}.json -> ${key}: contains curly quotes (breaks fix-smartquotes hook)`);
            }
        }

        if (locale === "en") continue;

        const enEntries = enByNs.get(ns);
        const missing = [...enEntries.keys()].filter((key) => !entries.has(key));
        const extra = [...entries.keys()].filter((key) => !enEntries.has(key));
        if (missing.length > 0) {
            errors.push(`${locale}/${ns}.json missing ${missing.length} key(s): ${missing.slice(0, 10).join(", ")}`);
        }
        if (extra.length > 0) {
            errors.push(`${locale}/${ns}.json has ${extra.length} extra key(s): ${extra.slice(0, 10).join(", ")}`);
        }

        for (const [key, enValue] of enEntries) {
            const value = entries.get(key);
            if (typeof value !== "string") continue;
            if (enValue.length > 0 && value.trim().length === 0 && !(ns === "actions" && ALLOWED_EMPTY_KEY_RE.test(key))) {
                errors.push(`${locale}/${ns}.json -> ${key}: translation is empty`);
            }

            const enVars = new Set(enValue.match(VAR_RE) ?? []);
            const locVars = new Set(value.match(VAR_RE) ?? []);
            const unknownVars = [...locVars].filter((v) => !enVars.has(v));
            if (unknownVars.length > 0) {
                errors.push(`${locale}/${ns}.json -> ${key}: unknown variable(s) ${unknownVars.join(", ")}`);
            }

            const omittedVars = [...enVars].filter((v) => !locVars.has(v));
            const singularCountOmission = key.endsWith("_one") && omittedVars.length === 1 && omittedVars[0] === "{{count}}";
            if (omittedVars.length > 0 && !singularCountOmission && !ALLOWED_OMITTED_VARS.has(`${locale}:${ns}.${key}`)) {
                errors.push(`${locale}/${ns}.json -> ${key}: missing variable(s) ${omittedVars.join(", ")}`);
            }

            const trackedTags = new Set([
                ...KNOWN_HTML_TAGS,
                ...[...enValue.matchAll(CLOSE_TAG_RE)].map((m) => m[1]),
                ...[...value.matchAll(CLOSE_TAG_RE)].map((m) => m[1]),
                ...[...enValue.matchAll(SELF_CLOSE_TAG_RE)].map((m) => m[1]),
                ...[...value.matchAll(SELF_CLOSE_TAG_RE)].map((m) => m[1]),
            ]);
            const enParsed = parseTransTags(enValue, trackedTags);
            const locParsed = parseTransTags(value, trackedTags);
            if (enParsed.error) {
                errors.push(`en/${ns}.json -> ${key}: invalid <Trans> markup (${enParsed.error})`);
            } else if (locParsed.error) {
                errors.push(`${locale}/${ns}.json -> ${key}: invalid <Trans> markup (${locParsed.error})`);
            } else if (enParsed.tags.join(",") !== locParsed.tags.join(",")) {
                errors.push(
                    `${locale}/${ns}.json -> ${key}: <Trans> tags [${locParsed.tags.join(", ")}] != en [${enParsed.tags.join(", ")}]`,
                );
            }
        }
    }
}

if (errors.length > 0) {
    for (const err of errors) {
        console.error(`ERROR: ${err}`);
    }
    process.exit(1);
}

console.log(`Checked ${registered.length} locales (${registered.join(", ")}) across ${NAMESPACES.length} namespaces: OK`);
