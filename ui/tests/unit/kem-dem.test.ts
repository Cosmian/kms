import { describe, expect, test } from "vitest";

import { readLeb128, writeLeb128 } from "../../src/utils/kem";
import { kemDemDecrypt, kemDemEncrypt, parseKemDem } from "../../src/utils/kemDem";

const fromHex = (hex: string): Uint8Array => Uint8Array.from(hex.match(/../g)!.map((b) => parseInt(b, 16)));

// Interoperability vectors, shared with `crate/crypto/src/crypto/pqc/kem_dem.rs`:
// A was produced by the Rust code (`ckms pqc encrypt`), B by `kemDemEncrypt`.
const SHARED_SECRET = fromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
const ENCAPSULATION = fromHex("c0ffee");
const PLAINTEXT = "Cosmian KMS KEM-DEM interop";
const VECTOR_A = "0103c0ffee83d864adc3e7a3cab5b5d71cda77c05e1eace8577f7019baf37f7ab3d8588f089cb917db4371d45f9749532472221a80d4b317425b1c00";
const VECTOR_B = "0103c0ffee3af126a54e76841daff58031a5f56341b363b3441b0d4a4059dfbcda750f1d2e321d23a7efc8b89fe9f9a81dd09266d27d836d17e0887e";

const roundTrip = async (sharedSecret: Uint8Array, encapsulation: Uint8Array, plaintext: Uint8Array) => {
    const blob = await kemDemEncrypt({ sharedSecret, encapsulation }, plaintext);
    const parsed = parseKemDem(blob);
    expect(parsed.encapsulation).toEqual(encapsulation);
    return { blob, plaintext: await kemDemDecrypt(parsed, sharedSecret) };
};

describe("LEB128", () => {
    test("127 takes one byte, 128 two; reader and writer agree", () => {
        expect([...writeLeb128(127)]).toEqual([0x7f]);
        expect([...writeLeb128(128)]).toEqual([0x80, 0x01]);
        expect([...writeLeb128(1088)]).toEqual([0xc0, 0x08]);
        expect(readLeb128(writeLeb128(1088), 0)).toEqual([1088, 2]);
        expect(readLeb128(Uint8Array.of(0x80), 0)).toBeUndefined();
        expect(readLeb128(new Uint8Array(), 0)).toBeUndefined();
    });
});

describe("KEM-DEM", () => {
    test("decrypts the Rust and Web UI vectors", async () => {
        for (const vector of [VECTOR_A, VECTOR_B]) {
            const parsed = parseKemDem(fromHex(vector));
            expect(parsed.encapsulation).toEqual(ENCAPSULATION);
            expect(new TextDecoder().decode(await kemDemDecrypt(parsed, SHARED_SECRET))).toBe(PLAINTEXT);
        }
    });

    test("round trips 32 and 64 byte secrets, empty plaintexts and 128-byte encapsulations", async () => {
        const data = new TextEncoder().encode("hello");
        for (const [secret, encapsulation, plaintext] of [
            [new Uint8Array(32).fill(1), new Uint8Array(1088).fill(2), data],
            [new Uint8Array(64).fill(3), new Uint8Array(128).fill(4), new Uint8Array()],
        ]) {
            const { blob, plaintext: out } = await roundTrip(secret, encapsulation, plaintext);
            expect(blob[0]).toBe(1);
            // compare as arrays: WebCrypto returns a Node.js-realm buffer under jsdom
            expect([...out]).toEqual([...plaintext]);
        }
    });

    test("rejects a wrong secret and every altered part", async () => {
        const { blob } = await roundTrip(SHARED_SECRET, ENCAPSULATION, new TextEncoder().encode("secret"));
        await expect(kemDemDecrypt(parseKemDem(blob), new Uint8Array(32))).rejects.toThrow(/wrong private key or altered data/);
        // encapsulation (AAD), nonce, ciphertext, tag
        for (const index of [2, 5, 17, blob.length - 1]) {
            const altered = blob.slice();
            altered[index] ^= 1;
            await expect(kemDemDecrypt(parseKemDem(altered), SHARED_SECRET)).rejects.toThrow(/altered data/);
        }
        const otherVersion = blob.slice();
        otherVersion[0] = 2;
        expect(() => parseKemDem(otherVersion)).toThrow(/version 2/);
    });

    test("rejects malformed files", async () => {
        const min = Uint8Array.from([1, 1, 0xee, ...new Uint8Array(28)]);
        expect(parseKemDem(min).sealed.length).toBe(16);
        for (const blob of [
            [],
            [1],
            [1, 0x80],
            [1, 0],
            [1, 5, 1, 2],
            [1, 0x81, 0, 0xee, ...new Uint8Array(28)], // 1 on two bytes: not minimal
            [1, 0x83, 0x80, 0x80, 0x80, 0x80, 0, ...new Uint8Array(31)], // 3 on six bytes
            [...min.slice(0, -1)],
        ]) {
            expect(() => parseKemDem(Uint8Array.from(blob))).toThrow(/KEM-DEM/);
        }
        await expect(kemDemEncrypt({ sharedSecret: new Uint8Array(31), encapsulation: ENCAPSULATION }, new Uint8Array())).rejects.toThrow(
            /31 bytes/,
        );
        await expect(kemDemEncrypt({ sharedSecret: SHARED_SECRET, encapsulation: new Uint8Array() }, new Uint8Array())).rejects.toThrow(
            /empty/,
        );
    });
});
