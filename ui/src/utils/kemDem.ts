import { type KemEncapsulation, readLeb128, writeLeb128 } from "./kem";

/*
 * KEM-DEM file encryption, byte-compatible with `ckms pqc encrypt` / `ckms pqc decrypt`
 * (`crate/crypto/src/crypto/pqc/kem_dem.rs`):
 *   0x01 ‖ LEB128(len(encapsulation)) ‖ encapsulation ‖ nonce (12 B) ‖ ciphertext ‖ tag (16 B)
 * key = HKDF-SHA256(shared secret, no salt, info = "Cosmian KMS PQC KEM-DEM v1", 32 B);
 * AES-256-GCM with everything before the nonce as AAD.
 */

const KEM_DEM_FORMAT_VERSION = 1;
const HKDF_INFO = new TextEncoder().encode("Cosmian KMS PQC KEM-DEM v1");
const KEY_LENGTH = 32;
const NONCE_LENGTH = 12;
const TAG_LENGTH = 16;

/** A parsed KEM-DEM file; `encapsulation` goes to the KMS for decapsulation. */
export interface KemDemCiphertext {
    /** Version, length prefix and encapsulation: the AES-GCM AAD. */
    header: Uint8Array;
    encapsulation: Uint8Array;
    nonce: Uint8Array;
    /** Ciphertext followed by the tag, as WebCrypto expects it. */
    sealed: Uint8Array;
}

const concat = (parts: Uint8Array[]): Uint8Array => {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let offset = 0;
    for (const p of parts) {
        out.set(p, offset);
        offset += p.length;
    }
    return out;
};

const deriveKey = async (sharedSecret: Uint8Array, usage: KeyUsage): Promise<CryptoKey> => {
    const ikm = await crypto.subtle.importKey("raw", sharedSecret as BufferSource, "HKDF", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
        { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: HKDF_INFO },
        ikm,
        { name: "AES-GCM", length: KEY_LENGTH * 8 },
        false,
        [usage],
    );
};

/** Encrypt `plaintext` with the shared secret and prepend the encapsulation. */
export const kemDemEncrypt = async ({ sharedSecret, encapsulation }: KemEncapsulation, plaintext: Uint8Array): Promise<Uint8Array> => {
    // Every KEM served by the KMS yields >= 32 bytes; a shorter secret means a non-KEM key
    if (sharedSecret.length < KEY_LENGTH) {
        throw new Error(`KEM-DEM: the shared secret is ${sharedSecret.length} bytes; is the key an ML-KEM or hybrid KEM public key?`);
    }
    if (encapsulation.length === 0) {
        throw new Error("KEM-DEM: the KEM encapsulation is empty");
    }
    const header = concat([Uint8Array.of(KEM_DEM_FORMAT_VERSION), writeLeb128(encapsulation.length), encapsulation]);
    const nonce = crypto.getRandomValues(new Uint8Array(NONCE_LENGTH));
    const key = await deriveKey(sharedSecret, "encrypt");
    const sealed = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce, additionalData: header as BufferSource, tagLength: TAG_LENGTH * 8 },
        key,
        plaintext as BufferSource,
    );
    return concat([header, nonce, new Uint8Array(sealed)]);
};

/** Split a KEM-DEM file; throws on another version, a bad length prefix or truncated data. */
export const parseKemDem = (blob: Uint8Array): KemDemCiphertext => {
    if (blob.length === 0) {
        throw new Error("KEM-DEM: the encrypted data is truncated");
    }
    if (blob[0] !== KEM_DEM_FORMAT_VERSION) {
        throw new Error(`KEM-DEM: format version ${blob[0]} is not supported; is this a file from PQC Encrypt?`);
    }
    const prefix = readLeb128(blob, 1);
    if (prefix === undefined) {
        throw new Error("KEM-DEM: bad encapsulation length");
    }
    const [length, start] = prefix;
    if (length === 0) {
        throw new Error("KEM-DEM: the KEM encapsulation is empty");
    }
    // only the shortest LEB128 encoding, as written by both encoders and read by `ckms`
    if (start - 1 !== writeLeb128(length).length) {
        throw new Error("KEM-DEM: the encapsulation length is not minimally encoded");
    }
    const headerEnd = start + length;
    if (headerEnd + NONCE_LENGTH + TAG_LENGTH > blob.length) {
        throw new Error("KEM-DEM: the encrypted data is truncated");
    }
    return {
        header: blob.subarray(0, headerEnd),
        encapsulation: blob.subarray(start, headerEnd),
        nonce: blob.subarray(headerEnd, headerEnd + NONCE_LENGTH),
        sealed: blob.subarray(headerEnd + NONCE_LENGTH),
    };
};

/** Decrypt with the decapsulated shared secret; throws on a wrong key or altered data. */
export const kemDemDecrypt = async ({ header, nonce, sealed }: KemDemCiphertext, sharedSecret: Uint8Array): Promise<Uint8Array> => {
    const key = await deriveKey(sharedSecret, "decrypt");
    try {
        const plaintext = await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: nonce as BufferSource, additionalData: header as BufferSource, tagLength: TAG_LENGTH * 8 },
            key,
            sealed as BufferSource,
        );
        return new Uint8Array(plaintext);
    } catch {
        throw new Error("KEM-DEM: decryption failed, wrong private key or altered data");
    }
};
