import { expect, test } from "vitest";

import { buildTimestampRequest, containsBytes, timestampResponseStatus } from "../../src/utils/timestamp";

test("builds the DER TimeStampReq of a SHA-256 imprint", () => {
    const imprint = new Uint8Array(32).fill(0x42);
    const request = buildTimestampRequest(imprint, Uint8Array.from([0xff, 1, 2, 3, 4, 5, 6, 7]));
    expect(request.length).toBe(69);
    expect(request[0]).toBe(0x30);
    expect(request[1]).toBe(request.length - 2);
    // version 1, SHA-256 AlgorithmIdentifier, the imprint, a positive nonce, certReq TRUE
    expect([...request.slice(2, 5)]).toEqual([0x02, 0x01, 0x01]);
    expect([...request.slice(7, 22)]).toEqual([0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00]);
    expect([...request.slice(24, 56)]).toEqual([...imprint]);
    expect([...request.slice(56, 60)]).toEqual([0x02, 0x08, 0x7f, 0x01]);
    expect([...request.slice(66)]).toEqual([0x01, 0x01, 0xff]);
});

test("rejects an imprint or nonce of the wrong size", () => {
    expect(() => buildTimestampRequest(new Uint8Array(20), new Uint8Array(8))).toThrow();
    expect(() => buildTimestampRequest(new Uint8Array(32), new Uint8Array(4))).toThrow();
});

test("reads the status of a TimeStampResp", () => {
    // SEQUENCE { SEQUENCE { INTEGER 0 } } (granted), and a rejection (2) with a status string
    expect(timestampResponseStatus(Uint8Array.from([0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x00]))).toBe(0);
    expect(timestampResponseStatus(Uint8Array.from([0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02]))).toBe(2);
    expect(() => timestampResponseStatus(Uint8Array.from([0x30, 0x05, 0x30]))).toThrow();
    expect(() => timestampResponseStatus(Uint8Array.from([0x04, 0x00]))).toThrow();
});

test("finds a byte run in a reply", () => {
    const reply = Uint8Array.from([1, 2, 3, 4, 5]);
    expect(containsBytes(reply, Uint8Array.from([3, 4]))).toBe(true);
    expect(containsBytes(reply, Uint8Array.from([4, 3]))).toBe(false);
    expect(containsBytes(reply, Uint8Array.from([5, 6]))).toBe(false);
});
