import { describe, expect, it } from "vitest";
import { DARK_CONTRAST_PAIRS } from "../../src/theme/darkTokens";

const luminance = (hex: string): number => {
    const [r, g, b] = [1, 3, 5].map((i) => {
        const c = parseInt(hex.slice(i, i + 2), 16) / 255;
        return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};

const contrast = (fg: string, bg: string): number => {
    const [hi, lo] = [luminance(fg), luminance(bg)].sort((a, b) => b - a);
    return (hi + 0.05) / (lo + 0.05);
};

describe("dark theme WCAG AA contrast", () => {
    it.each(DARK_CONTRAST_PAIRS.map((p) => [...p]))("%s (%s on %s) >= %s:1", (_name, fg, bg, min) => {
        expect(contrast(fg as string, bg as string)).toBeGreaterThanOrEqual(min as number);
    });
});
