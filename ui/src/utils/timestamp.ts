import { stripHtml } from "./utils";

// DER AlgorithmIdentifier of SHA-256 (RFC 3161 §2.4.1 MessageImprint.hashAlgorithm)
const SHA256_ALGORITHM_ID = [0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00];

/** A DER INTEGER is signed and minimal: force the top bit to 0 and the first byte to non-zero. */
/** A time-stamp reply that was refused (`status` set) or cannot be used; the UI translates it. */
export class TimestampReplyError extends Error {
    constructor(
        message: string,
        readonly status?: number,
    ) {
        super(message);
    }
}

const derPositiveNonce = (nonce: Uint8Array): Uint8Array => {
    const positive = Uint8Array.from(nonce);
    positive[0] = (positive[0] & 0x7f) | 0x01;
    return positive;
};

/** Whether `haystack` contains `needle` as a contiguous byte run. */
export const containsBytes = (haystack: Uint8Array, needle: Uint8Array): boolean => {
    for (let i = 0; i + needle.length <= haystack.length; i++) {
        if (needle.every((byte, j) => haystack[i + j] === byte)) {
            return true;
        }
    }
    return false;
};

/**
 * DER `TimeStampReq` (RFC 3161 §2.4.1) for a SHA-256 imprint: version 1, the imprint, an 8-byte
 * nonce and `certReq = TRUE`. The structure is fixed-size, so the lengths are constants.
 */
export const buildTimestampRequest = (imprint: Uint8Array, nonce: Uint8Array): Uint8Array => {
    if (imprint.length !== 32 || nonce.length !== 8) {
        throw new Error("A SHA-256 imprint (32 bytes) and an 8-byte nonce are required");
    }
    const positiveNonce = derPositiveNonce(nonce);
    return Uint8Array.from([
        0x30,
        0x43, // TimeStampReq
        0x02,
        0x01,
        0x01, // version
        0x30,
        0x31, // messageImprint
        ...SHA256_ALGORITHM_ID,
        0x04,
        0x20,
        ...imprint,
        0x02,
        0x08,
        ...positiveNonce, // nonce
        0x01,
        0x01,
        0xff, // certReq
    ]);
};

/** The end offset of the DER element of tag `tag` at `pos`, and where its content starts. */
const readHeader = (der: Uint8Array, pos: number, tag: number): { start: number; end: number } => {
    if (der[pos] !== tag) {
        throw new TimestampReplyError("Malformed time-stamp response");
    }
    let length = der[pos + 1];
    let start = pos + 2;
    if (length & 0x80) {
        const count = length & 0x7f;
        if (count === 0 || count > 4) {
            throw new TimestampReplyError("Malformed time-stamp response");
        }
        length = 0;
        for (let i = 0; i < count; i++) {
            length = length * 256 + der[pos + 2 + i];
        }
        start = pos + 2 + count;
    }
    if (start + length > der.length) {
        throw new TimestampReplyError("Truncated time-stamp response");
    }
    return { start, end: start + length };
};

/** `PKIStatusInfo.status` of a DER `TimeStampResp`: 0 granted, 1 granted with modifications, 2 rejection... */
export const timestampResponseStatus = (der: Uint8Array): number => {
    const response = readHeader(der, 0, 0x30);
    const statusInfo = readHeader(der, response.start, 0x30);
    const status = readHeader(der, statusInfo.start, 0x02);
    if (status.end - status.start !== 1) {
        throw new TimestampReplyError("Malformed time-stamp response");
    }
    return der[status.start];
};

/** Asks the KMS Timestamping Authority (`POST /tsp`) to time-stamp `data`; only its SHA-256 is sent. */
export const requestTimestamp = async (data: Uint8Array, serverUrl: string): Promise<Uint8Array> => {
    const imprint = new Uint8Array(await crypto.subtle.digest("SHA-256", data as BufferSource));
    const nonce = crypto.getRandomValues(new Uint8Array(8));
    const request = buildTimestampRequest(imprint, nonce);
    const response = await fetch(`${serverUrl}/tsp`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/timestamp-query" },
        body: request as BufferSource,
    });
    if (!response.ok) {
        throw new Error(`${response.status}: ${stripHtml(await response.text())}`);
    }
    const reply = new Uint8Array(await response.arrayBuffer());
    const status = timestampResponseStatus(reply);
    if (status > 1) {
        throw new TimestampReplyError(`The time-stamp request was refused (status ${status})`, status);
    }
    // Sanity check only (RFC 3161 §2.4.2): the token must echo our imprint and nonce. The
    // signature is NOT verified here; use `ckms tsp verify` or `openssl ts -verify` for that.
    if (!containsBytes(reply, imprint) || !containsBytes(reply, derPositiveNonce(nonce))) {
        throw new TimestampReplyError("The time-stamp reply does not match the request (imprint or nonce)");
    }
    return reply;
};
