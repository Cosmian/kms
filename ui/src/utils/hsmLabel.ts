export const HSM_LABEL_VENDOR_ATTRIBUTE = "hsm-label";

// serde_wasm_bindgen yields JS Maps for JSON objects; accept plain objects too.
const field = (obj: unknown, name: string): unknown => {
    if (obj instanceof Map) return obj.get(name);
    if (obj && typeof obj === "object") return (obj as Record<string, unknown>)[name];
    return undefined;
};

/** Raw CKA_LABEL from a parsed GetAttributes map (entries may be Maps or plain objects). */
export function extractHsmLabel(attributes: Map<string, unknown>): string | undefined {
    const vendorAttributes = attributes.get("Attribute");
    if (!Array.isArray(vendorAttributes)) return undefined;
    // The vendor identification is not checked: the KMS vendor id is configurable.
    for (const item of vendorAttributes) {
        if (field(item, "AttributeName") !== HSM_LABEL_VENDOR_ATTRIBUTE) continue;
        const value = field(item, "AttributeValue");
        if (field(value, "_t") === "TextString") return String(field(value, "_c"));
    }
    return undefined;
}

/** Copy of a parsed GetAttributes map without the `hsm-label` vendor attribute (shown on its own line). */
export function withoutHsmLabel(attributes: Map<string, unknown>): Map<string, unknown> {
    const copy = new Map(attributes);
    const vendorAttributes = copy.get("Attribute");
    if (!Array.isArray(vendorAttributes)) return copy;
    const rest = vendorAttributes.filter((item) => field(item, "AttributeName") !== HSM_LABEL_VENDOR_ATTRIBUTE);
    if (rest.length) copy.set("Attribute", rest);
    else copy.delete("Attribute");
    return copy;
}
