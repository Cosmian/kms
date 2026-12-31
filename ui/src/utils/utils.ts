import type { Dayjs } from "dayjs";

export type AuthMethod = "None" | "JWT" | "CERT" | "AUTH_VERIFIER" | "AUTH_VERIFIER_SAML" | "SPIFFE" | undefined;

/** Root of the Cosmian docs site (not the KMS-specific book — see `docsUrl`). */
export const DOCS_BASE_URL = "https://docs.cosmian.com";

/**
 * Build a link into the KMS mdBook docs site from a `documentation/docs/` file path
 * (no `.md`, no leading/trailing slash — e.g. `configuration/authorization/key_ceremony`).
 */
export const docsUrl = (path: string, hash?: string): string =>
    `${DOCS_BASE_URL}/key_management_system/${path}.html${hash ? `#${hash}` : ""}`;

/** Strip HTML tags from error responses (server may return HTML error pages). */
export const stripHtml = (text: string): string =>
    text
        .replace(/<[^>]*>/g, "")
        .replace(/\s+/g, " ")
        .trim();

/** The server, or a proxy in front of it, answered with a body that is not the expected JSON. */
export class UnexpectedResponseError extends Error {}

/** Parse a 2xx response body as JSON, throwing a readable error when a proxy returns HTML or an empty body. */
export const parseJsonResponse = async (response: Response): ReturnType<Response["json"]> => {
    const text = await response.text();
    try {
        return JSON.parse(text);
    } catch {
        const snippet = stripHtml(text).slice(0, 120);
        throw new UnexpectedResponseError(`Expected JSON (HTTP ${response.status}): ${snippet || "empty response"}`);
    }
};

/**
 * Maximum file size (in bytes) for server-side encryption.
 * The KMS server accepts up to 64 MB JSON payloads. The TTLV JSON format encodes
 * binary data as uppercase hex strings (2× expansion), so the effective cleartext
 * limit is 64 MB / 2 ≈ 32 MB (with margin for the JSON envelope).
 */
export const MAX_UPLOAD_SIZE_BYTES = 30 * 1024 * 1024;

/** Human-readable file size formatting. */
export const formatFileSize = (bytes: number): string => {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
};

/** Even-length hex string (as enforced by the form rules) to bytes. */
export const hexToBytes = (hex: string): Uint8Array => Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));

/** Strictly parse an integer or finite float string; returns `null` on empty, trailing junk, or out-of-range input. */
export const parseNumericInput = (raw: string, dataType: string): number | null => {
    const s = raw.trim();
    if (!s) return null;
    if (dataType === "integer") {
        if (!/^[+-]?\d+$/.test(s)) return null;
        const n = Number(s);
        return Number.isSafeInteger(n) ? n : null;
    }
    if (!/^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$/.test(s)) return null;
    const n = Number(s);
    return Number.isFinite(n) ? n : null;
};

/** Ant Design Form rule rejecting non-numeric strings when `data_type` is `"integer"` or `"float"`. */
export const numericFieldRule =
    (message: string) =>
    ({ getFieldValue }: { getFieldValue: (name: string) => unknown }) => ({
        validator: (_: unknown, v: unknown) =>
            typeof v !== "string" ||
            !v.trim() ||
            getFieldValue("data_type") === "date" ||
            parseNumericInput(v, String(getFieldValue("data_type"))) !== null
                ? Promise.resolve()
                : Promise.reject(new Error(message)),
    });

/** Extract raw signature bytes from a parsed KMIP SignResponse across wasm casing/encodings. */
export const extractSignatureBytes = (response: unknown): Uint8Array => {
    if (typeof response !== "object" || response === null) return new Uint8Array();
    const respObj = response as Record<string, unknown>;
    const sigCandidate = respObj.SignatureData ?? respObj.signature_data ?? respObj.signatureData;
    if (sigCandidate instanceof Uint8Array) return sigCandidate;
    if (Array.isArray(sigCandidate)) return new Uint8Array(sigCandidate as number[]);
    if (typeof sigCandidate === "string") {
        const base64 = sigCandidate.trim();
        return Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
    }
    return new Uint8Array();
};

/** Try to extract and decode a hex or base64 text signature; keep the original bytes on failure. */
export const decodeUploadedSignature = (sigBuf: Uint8Array | undefined): Uint8Array | undefined => {
    if (!sigBuf || sigBuf.byteLength === 0) return sigBuf;
    try {
        const text = new TextDecoder().decode(sigBuf).trim();
        const body = text
            .replace(/^-----.*-----$/gm, "")
            .replace(/^[A-Za-z0-9_-]+:\s*/, "")
            .trim();
        const compact = body.replace(/\s+/g, "");
        let decoded: Uint8Array | undefined;
        // Check hex before atob(): hex chars are a subset of Base64 and would decode to wrong bytes.
        if (/^(?:0x)?([0-9a-fA-F]{2})+$/i.test(compact)) {
            decoded = hexToBytes(compact.replace(/^0x/i, ""));
        } else {
            const candidate =
                compact.length >= 16 && compact.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(compact)
                    ? compact
                    : (Array.from(body.matchAll(/[A-Za-z0-9+/=]{16,}/g))
                          .map((m) => m[0])
                          .sort((a, b) => b.length - a.length)[0] ?? body);
            decoded = Uint8Array.from(atob(candidate), (c) => c.charCodeAt(0));
        }
        if (decoded.byteLength > 0) return decoded;
    } catch {
        // Ignore decode issues; keep original bytes
    }
    return sigBuf;
};

export const fetchWhoAmI = async (serverUrl: string): Promise<{ user_id: string } | null> => {
    try {
        const kmsUrl = serverUrl + "/ui/whoami";
        const response = await fetch(kmsUrl, {
            method: "GET",
            credentials: "include",
        });
        if (!response.ok) throw new Error("Failed to fetch session user");

        const data: { user_id: string } = await response.json();
        return data;
    } catch {
        return null;
    }
};

export const fetchAuthMethod = async (serverUrl: string): Promise<AuthMethod> => {
    // Completely skip the fetch if we're in dev mode to avoid unnecessary friction.
    if (import.meta.env.VITE_DEV_MODE === "true") {
        return "None";
    }
    try {
        const kmsUrl = serverUrl + "/ui/auth_method";
        const response = await fetch(kmsUrl, {
            method: "GET",
            credentials: "include",
        });
        if (!response.ok) throw new Error("Failed to fetch auth method");

        const data: { auth_method: AuthMethod } = await response.json();
        return data.auth_method;
    } catch (error) {
        console.error(error);
        return undefined;
    }
};

/** Result of `GET /ui/auth_method` — ordered method list plus optional realm list. */
type AuthConfig = {
    methods: AuthMethod[];
    /** Realm list for the Auth Verifier UI login form. Empty when not configured. */
    authVerifierRealms: string[];
};

/**
 * True only when CERT is the sole configured method, so auto-login via the
 * ambient client certificate does not preempt the user's method choice when
 * multiple methods are configured.
 */
export const shouldAutoLoginWithCert = (methods: AuthMethod[]): boolean => methods.length === 1 && methods[0] === "CERT";

/**
 * Fetch the ordered list of configured UI login methods (primary first) together
 * with any configured Auth Verifier realms.
 *
 * Reads the `auth_methods` array from `GET /ui/auth_method`. Falls back to the
 * singular `auth_method` field for older servers that don't yet return the array.
 * Returns an empty `methods` array when authentication is disabled ("None") and
 * `undefined` on network/parse failure (so callers can distinguish "no methods"
 * from "server unreachable").
 */
export const fetchAuthMethods = async (serverUrl: string): Promise<AuthConfig | undefined> => {
    // Skip the fetch in dev mode to avoid unnecessary friction (no auth enforced).
    if (import.meta.env.VITE_DEV_MODE === "true") {
        return { methods: [], authVerifierRealms: [] };
    }
    try {
        const kmsUrl = serverUrl + "/ui/auth_method";
        const response = await fetch(kmsUrl, {
            method: "GET",
            credentials: "include",
        });
        if (!response.ok) throw new Error("Failed to fetch auth methods");

        const data: {
            auth_method?: AuthMethod;
            auth_methods?: AuthMethod[];
            auth_verifier_realms?: string[];
        } = await response.json();

        const authVerifierRealms: string[] = Array.isArray(data.auth_verifier_realms) ? data.auth_verifier_realms : [];

        let methods: AuthMethod[];
        if (Array.isArray(data.auth_methods)) {
            // Filter out the "None" sentinel: an empty array means no auth configured.
            methods = data.auth_methods.filter((m): m is AuthMethod => m !== undefined && m !== "None");
        } else if (data.auth_method && data.auth_method !== "None") {
            // Backward-compatibility: older servers only return the singular field.
            methods = [data.auth_method];
        } else {
            methods = [];
        }
        return { methods, authVerifierRealms };
    } catch (error) {
        console.error(error);
        return undefined;
    }
};

/** Outcome of a `POST /ui/login_as` call — mirrors the KMS server's `AuthVerifierLoginResponse`. */
type AuthVerifierLoginNextStep = "Authenticated" | "TotpRequired";

/**
 * Log in against the Auth Verifier authentication server via the KMS's BFF proxy
 * (`POST /ui/login_as`). On success the KMS stores the authenticated user in the
 * session cookie; the AS's JWT never reaches the browser.
 *
 * Pass `totpCode` once the caller has already received a `"TotpRequired"` response.
 * Pass `realm` when the server is configured with multiple realms; omit to use the
 * server-side default (first configured realm).
 */
export const loginAuthVerifier = async (
    serverUrl: string,
    username: string,
    password: string,
    totpCode?: string,
    realm?: string,
): Promise<AuthVerifierLoginNextStep> => {
    const kmsUrl = serverUrl + "/ui/login_as";
    const response = await fetch(kmsUrl, {
        method: "POST",
        credentials: "include",
        headers: {
            "Content-Type": "application/json",
        },
        body: JSON.stringify({ username, password, totp_code: totpCode, realm }),
    });

    if (!response.ok) {
        const text = await response.text();
        let message: string | undefined;
        try {
            const parsed: unknown = JSON.parse(text);
            if (parsed && typeof parsed === "object" && "error" in parsed && typeof parsed.error === "string") {
                message = parsed.error;
            }
        } catch {
            const snippet = stripHtml(text).slice(0, 120);
            if (snippet) message = `Login failed (${response.status}): ${snippet}`;
        }
        throw new Error(message ?? `Login failed (${response.status})`);
    }

    const data: unknown = await parseJsonResponse(response);
    const step = data && typeof data === "object" && "next_step" in data ? data.next_step : undefined;
    if (step !== "Authenticated" && step !== "TotpRequired") {
        throw new Error(`Unexpected login response (HTTP ${response.status})`);
    }
    return step;
};

interface KmipRequestOptions {
    timeoutMs?: number;
}

export const sendKmipRequest = async (request: object, serverUrl: string, options?: KmipRequestOptions) => {
    const kmsUrl = serverUrl + "/kmip/2_1";
    const timeoutMs = options?.timeoutMs;
    const controller = timeoutMs === undefined ? undefined : new AbortController();
    const timeoutHandle = timeoutMs === undefined ? undefined : setTimeout(() => controller?.abort(), timeoutMs);

    try {
        const response = await fetch(kmsUrl, {
            method: "POST",
            credentials: "include",
            signal: controller?.signal,
            headers: {
                "Content-Type": "application/json",
            },
            body: JSON.stringify(request),
        });

        if (!response.ok) {
            const errorText = await response.text();
            throw new Error(`${response.status}: ${stripHtml(errorText)}`);
        }

        return JSON.stringify(await parseJsonResponse(response));
    } finally {
        clearTimeout(timeoutHandle);
    }
};

export const postNoTTLVRequest = async (path: string, request: object, serverUrl: string) => {
    const kmsUrl = serverUrl + path;
    const response = await fetch(kmsUrl, {
        method: "POST",
        credentials: "include",
        headers: {
            "Content-Type": "application/json",
        },
        body: JSON.stringify(request),
    });

    if (!response.ok) {
        const errorText = await response.text();
        throw new Error(`${response.status}: ${stripHtml(errorText)}`);
    }

    return await parseJsonResponse(response);
};

export const deleteNoTTLVRequest = async (path: string, serverUrl: string) => {
    const response = await fetch(serverUrl + path, { method: "DELETE", credentials: "include" });

    if (!response.ok) {
        const errorText = await response.text();
        throw new Error(`${response.status}: ${stripHtml(errorText)}`);
    }

    return await response.json();
};

export const putNoContentRequest = async (path: string, request: object, serverUrl: string) => {
    const response = await fetch(serverUrl + path, {
        method: "PUT",
        credentials: "include",
        headers: {
            "Content-Type": "application/json",
        },
        body: JSON.stringify(request),
    });

    if (!response.ok) {
        const errorText = await response.text();
        throw new Error(`${response.status}: ${stripHtml(errorText)}`);
    }
};

export const getTextRequest = async (path: string, serverUrl: string) => {
    const response = await fetch(serverUrl + path, { method: "GET" });

    if (!response.ok) {
        const errorText = await response.text();
        throw new Error(`${response.status}: ${stripHtml(errorText)}`);
    }

    return await response.text();
};

export const getNoTTLVRequest = async (path: string, serverUrl: string, timeoutMs = 30_000) => {
    const kmsUrl = serverUrl + path;

    const controller = new AbortController();
    const timeoutHandle = setTimeout(() => controller.abort(), timeoutMs);

    const response = await fetch(kmsUrl, {
        method: "GET",
        credentials: "include",
        signal: controller.signal,
        headers: {},
    });

    clearTimeout(timeoutHandle);

    if (!response.ok) {
        const errorText = await response.text();
        throw new Error(`${response.status}: ${stripHtml(errorText)}`);
    }

    return await parseJsonResponse(response);
};

/** GET `path` and return the raw response bytes (binary downloads such as archives). */
export const getBytesRequest = async (path: string, serverUrl: string, timeoutMs = 30_000): Promise<Uint8Array> => {
    const kmsUrl = serverUrl + path;

    const controller = new AbortController();
    const timeoutHandle = setTimeout(() => controller.abort(), timeoutMs);

    const response = await fetch(kmsUrl, {
        method: "GET",
        credentials: "include",
        signal: controller.signal,
        headers: {},
    });

    clearTimeout(timeoutHandle);

    if (!response.ok) {
        const errorText = await response.text();
        throw new Error(`${response.status}: ${stripHtml(errorText)}`);
    }

    return new Uint8Array(await response.arrayBuffer());
};

export const downloadFile = (data: string | Uint8Array, filename: string, mimeType: string) => {
    const blobData =
        data instanceof Uint8Array ? [data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer] : [data];
    const blob = new Blob(blobData, { type: mimeType });
    const url = URL.createObjectURL(blob);

    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);

    URL.revokeObjectURL(url);
};

export const saveDecryptedFile = (data: Uint8Array, fileName: string, mimeType: string) => {
    // Raw bytes: decoding as UTF-8 text would corrupt any binary plaintext.
    const blob = new Blob([new Uint8Array(data)], { type: mimeType === "application/pdf" ? mimeType : "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = fileName;
    document.body.appendChild(link);

    setTimeout(() => {
        link.click();
        document.body.removeChild(link);
    }, 66);

    setTimeout(() => URL.revokeObjectURL(url), 1000);
};

export const getMimeType = (fileName: string): string => {
    const extension = fileName.split(".").pop()?.toLowerCase() || "";

    const mimeTypes: Record<string, string> = {
        pdf: "application/pdf",
        txt: "text/plain",
        csv: "text/csv",
        json: "application/json",
        xml: "application/xml",
        png: "image/png",
        jpg: "image/jpeg",
        jpeg: "image/jpeg",
        gif: "image/gif",
        mp4: "video/mp4",
        mp3: "audio/mpeg",
        zip: "application/zip",
        tar: "application/x-tar",
        rar: "application/vnd.rar",
    };

    return mimeTypes[extension] || "application/octet-stream";
};

export type ObjectType =
    "rsa" | "ec" | "symmetric" | "fpe" | "covercrypt" | "pqc" | "pgp" | "certificate" | "secret-data" | "opaque-object";

export const getObjectLabel = (type: ObjectType): string => {
    switch (type) {
        case "rsa":
        case "ec":
        case "symmetric":
        case "fpe":
        case "covercrypt":
        case "pqc":
        case "pgp":
            return "key";
        case "certificate":
            return "certificate";
        case "secret-data":
            return "secret data";
        case "opaque-object":
            return "opaque object";
        default:
            return "object";
    }
};

/**
 * Builds the `options` object of the WASM `create_*_ttlv_request` exports from a create form:
 * wrapping key id and optional activation / deactivation dates, as Unix seconds (UTC).
 * A missing date keeps the server default (activation = creation time, no deactivation).
 * `vendorAttributes` are custom attributes as `VENDOR:NAME=[TYPE:]VALUE`, created with the object.
 */
export const toCreateOptions = (values: {
    wrappingKeyId?: string;
    activationDate?: Dayjs | null;
    deactivationDate?: Dayjs | null;
    vendorAttributes?: string[];
}) => ({
    wrap_key_id: values.wrappingKeyId,
    activation_date: values.activationDate ? values.activationDate.unix() : undefined,
    deactivation_date: values.deactivationDate ? values.deactivationDate.unix() : undefined,
    vendor_attributes: values.vendorAttributes,
});
