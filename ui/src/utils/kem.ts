/** A KEM `Encrypt` result: the shared secret and the encapsulation (KEM ciphertext). */
export interface KemEncapsulation {
    sharedSecret: Uint8Array;
    encapsulation: Uint8Array;
}

/**
 * Read the LEB128 length at `offset`; returns `[length, offset after the prefix]`, or
 * `undefined` for a missing, unterminated or over-long (> 35 bits) prefix.
 */
export const readLeb128 = (bytes: Uint8Array, offset: number): [number, number] | undefined => {
    let length = 0;
    for (let shift = 0; ; shift += 7) {
        const byte = bytes[offset++];
        if (byte === undefined || shift > 28) return undefined;
        length += (byte & 0x7f) * 2 ** shift;
        if ((byte & 0x80) === 0) return [length, offset];
    }
};

/** LEB128 encoding of a non-negative integer, as written by the KMS serializer. */
export const writeLeb128 = (value: number): Uint8Array => {
    const out: number[] = [];
    let rest = value;
    do {
        const low = rest % 0x80;
        rest = Math.floor(rest / 0x80);
        out.push(rest > 0 ? low | 0x80 : low);
    } while (rest > 0);
    return Uint8Array.from(out);
};

/**
 * Split the `Data` of a KEM `Encrypt` response. Every KEM (ML-KEM, X25519MLKEM768,
 * X448MLKEM1024, ConfigurableKEM) packs `(shared secret, encapsulation)` as two
 * length-prefixed byte strings: LEB128 length, then the bytes. `IVCounterNonce` is empty.
 */
export const unpackKemEncapsulation = (data: Uint8Array | number[]): KemEncapsulation => {
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    let offset = 0;
    const readBytes = (): Uint8Array => {
        const prefix = readLeb128(bytes, offset);
        if (prefix === undefined) {
            throw new Error("Invalid KEM response: bad length prefix");
        }
        const [length, start] = prefix;
        if (start + length > bytes.length) {
            throw new Error("Invalid KEM response: truncated data");
        }
        offset = start + length;
        return bytes.slice(start, offset);
    };
    const sharedSecret = readBytes();
    const encapsulation = readBytes();
    if (offset !== bytes.length) {
        throw new Error("Invalid KEM response: trailing data");
    }
    return { sharedSecret, encapsulation };
};
