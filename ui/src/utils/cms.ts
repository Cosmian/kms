import { stripHtml } from "./utils";

/** Base64url without padding (RFC 4648 §5), the encoding of every binary field of `/v1/cms/*`. */
export const toBase64Url = (bytes: Uint8Array): string => {
    let binary = "";
    // chunked: String.fromCharCode(...bytes) overflows the call stack on large files
    for (let i = 0; i < bytes.length; i += 0x8000) {
        binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

export const fromBase64Url = (text: string): Uint8Array => {
    const padded = text
        .replace(/-/g, "+")
        .replace(/_/g, "/")
        .padEnd(Math.ceil(text.length / 4) * 4, "=");
    return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
};

/** POSTs `body` to `/v1/cms/<operation>` and returns the JSON answer; the keys stay in the KMS. */
export const cmsRequest = async <T>(operation: "sign" | "verify" | "envelope" | "open", body: object, serverUrl: string): Promise<T> => {
    const response = await fetch(`${serverUrl}/v1/cms/${operation}`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
    });
    if (!response.ok) {
        throw new Error(`${response.status}: ${stripHtml(await response.text())}`);
    }
    return (await response.json()) as T;
};
