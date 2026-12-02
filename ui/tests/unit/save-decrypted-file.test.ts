import { expect, test, vi } from "vitest";

import { saveDecryptedFile } from "../../src/utils/utils";

test("saveDecryptedFile keeps binary bytes intact", async () => {
    let saved: Blob | undefined;
    URL.createObjectURL = vi.fn((b: Blob) => {
        saved = b;
        return "blob:x";
    });
    URL.revokeObjectURL = vi.fn();
    vi.useFakeTimers();
    const bytes = new Uint8Array([0, 255, 128, 0xc3, 0x28, 1]);
    saveDecryptedFile(bytes, "x.bin", "application/octet-stream");
    vi.runAllTimers();
    vi.useRealTimers();
    expect(saved).toBeDefined();
    const buf = await new Promise<ArrayBuffer>((resolve) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result as ArrayBuffer);
        reader.readAsArrayBuffer(saved!);
    });
    expect(new Uint8Array(buf)).toEqual(bytes);
});
