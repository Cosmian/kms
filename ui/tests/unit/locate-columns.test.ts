import { beforeEach, describe, expect, test, vi } from "vitest";
import {
    DEFAULT_LOCATE_COLUMNS,
    isDefaultLocateColumnPrefs,
    loadLocateColumnPrefs,
    mapWithLocateConcurrency,
    MAX_LOCKED_COLUMNS,
    normalizeLocateColumnPrefs,
    reorderUnlockedColumn,
    resetLocateColumnPrefs,
    saveLocateColumnPrefs,
    toggleLockedColumn,
} from "../../src/utils/locateColumns";

beforeEach(() => {
    const store = new Map<string, string>();
    vi.stubGlobal("localStorage", {
        getItem: (key: string) => store.get(key) ?? null,
        setItem: (key: string, value: string) => {
            store.set(key, value);
        },
        removeItem: (key: string) => {
            store.delete(key);
        },
        clear: () => {
            store.clear();
        },
    });
});

describe("Locate column preferences & locking", () => {
    test("normalizes malformed, missing, duplicate, and over-limit stored preferences", () => {
        expect(isDefaultLocateColumnPrefs(normalizeLocateColumnPrefs(null))).toBe(true);
        expect(isDefaultLocateColumnPrefs(normalizeLocateColumnPrefs("corrupted"))).toBe(true);

        const normalized = normalizeLocateColumnPrefs({
            order: ["date", "state", "date", "unknown_col"],
            locked: ["state", "date", "object_type", "key_format_type"],
        });
        // object_id is always first and locked, capped at MAX_LOCKED_COLUMNS total, all 7 columns present once.
        expect(normalized.locked).toHaveLength(MAX_LOCKED_COLUMNS);
        expect(normalized.locked).toEqual(["object_id", "date", "state"]);
        expect(normalized.order.slice(0, 3)).toEqual(["object_id", "date", "state"]);
        expect(normalized.order).toHaveLength(DEFAULT_LOCATE_COLUMNS.length);
    });

    test("locks up to 3 columns contiguously on the left, refuses a 4th lock, and refuses unlocking UID", () => {
        const base = resetLocateColumnPrefs();
        expect(toggleLockedColumn(base, "object_id")).toEqual({ prefs: base, limitReached: false });

        const step1 = toggleLockedColumn(base, "state");
        expect(step1.limitReached).toBe(false);
        expect(step1.prefs.locked).toEqual(["object_id", "state"]);
        expect(step1.prefs.order.slice(0, 2)).toEqual(["object_id", "state"]);

        const step2 = toggleLockedColumn(step1.prefs, "date");
        expect(step2.limitReached).toBe(false);
        expect(step2.prefs.locked).toEqual(["object_id", "state", "date"]);

        // 4th lock must be rejected.
        const step3 = toggleLockedColumn(step2.prefs, "object_type");
        expect(step3.limitReached).toBe(true);
        expect(step3.prefs).toEqual(step2.prefs);

        // Unlocking "state" leaves ["object_id", "date"] locked.
        const unlocked = toggleLockedColumn(step2.prefs, "state");
        expect(unlocked.prefs.locked).toEqual(["object_id", "date"]);
    });

    test("reorders unlocked columns, refuses moving locked columns, and round-trips through localStorage", () => {
        const base = resetLocateColumnPrefs();
        const reordered = reorderUnlockedColumn(base, "date", "object_type");
        expect(reordered.order.slice(0, 3)).toEqual(["object_id", "date", "object_type"]);

        // Locked UID cannot be moved or targeted.
        expect(reorderUnlockedColumn(reordered, "object_id", "state")).toEqual(reordered);
        expect(reorderUnlockedColumn(reordered, "state", "object_id")).toEqual(reordered);

        saveLocateColumnPrefs(reordered);
        expect(loadLocateColumnPrefs()).toEqual(reordered);
        expect(isDefaultLocateColumnPrefs(resetLocateColumnPrefs())).toBe(true);
    });

    test("aborts queued concurrency batches when signal is aborted", async () => {
        const controller = new AbortController();
        const visited: number[] = [];
        const items = Array.from({ length: 20 }, (_, i) => i);

        const out = await mapWithLocateConcurrency(
            items,
            async (item) => {
                visited.push(item);
                if (item === 3) controller.abort();
                return item * 2;
            },
            controller.signal,
        );

        // First batch of 8 ran and triggered abort; remaining 12 items were never started, and aborted batch is dropped.
        expect(visited.length).toBeLessThanOrEqual(8);
        expect(out).toEqual([]);
    });
});
