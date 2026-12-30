import { hexToBytes } from "./utils";

export type FpeDataType = "text" | "integer" | "float";

const HEX_RE = /^[0-9a-fA-F]*$/;

/** Build the `authenticated_data` bytes expected by the KMS server for FPE-FF1. */
export function buildFpeAuthenticatedData(dataType: string, alphabet?: string): Uint8Array | undefined {
    if (dataType === "text") {
        return new TextEncoder().encode(alphabet ?? "alpha_numeric");
    }
    if (dataType === "integer") {
        return new TextEncoder().encode(JSON.stringify({ type: "integer", alphabet: alphabet ?? "numeric" }));
    }
    if (dataType === "float") {
        return new TextEncoder().encode(JSON.stringify({ type: "float" }));
    }
    return undefined;
}

/** Validate an even-length hexadecimal tweak string and convert it to bytes. */
export function parseFpeTweakHex(hex: string, messages: { evenHexError: string; hexCharsError: string }): Uint8Array {
    if (hex.length % 2 !== 0) {
        throw new Error(messages.evenHexError);
    }
    if (!HEX_RE.test(hex)) {
        throw new Error(messages.hexCharsError);
    }
    return hexToBytes(hex);
}
