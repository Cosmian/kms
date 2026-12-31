export type LocateColumnKey =
    "object_id" | "object_type" | "cryptographic_algorithm" | "cryptographic_length" | "key_format_type" | "state" | "date";

export const DEFAULT_LOCATE_COLUMNS: readonly LocateColumnKey[] = [
    "object_id",
    "object_type",
    "cryptographic_algorithm",
    "cryptographic_length",
    "key_format_type",
    "state",
    "date",
];

export const MAX_LOCKED_COLUMNS = 3;
const LOCATE_ENRICH_CONCURRENCY = 8;

const STORAGE_KEY = "kms_locate_columns_v1";

export interface LocateColumnPrefs {
    order: LocateColumnKey[];
    locked: LocateColumnKey[];
}

/** A full batch without a server total (`LocatedItems`) may be followed by more matches. */
export const locateHasMore = (returned: number, requested: number, locatedItems: unknown): boolean =>
    returned > 0 && returned >= requested && locatedItems == null;

/** Run async mapper over `items` in bounded batches of `LOCATE_ENRICH_CONCURRENCY`, stopping early if `signal` aborts. */
export const mapWithLocateConcurrency = async <Input, Output>(
    items: Input[],
    map: (item: Input) => Promise<Output>,
    signal?: AbortSignal,
): Promise<Output[]> => {
    const results: Output[] = [];
    for (let index = 0; index < items.length; index += LOCATE_ENRICH_CONCURRENCY) {
        if (signal?.aborted) break;
        const batch = await Promise.all(items.slice(index, index + LOCATE_ENRICH_CONCURRENCY).map(map));
        if (signal?.aborted) break;
        results.push(...batch);
    }
    return results;
};

function isLocateColumnKey(val: unknown): val is LocateColumnKey {
    return typeof val === "string" && (DEFAULT_LOCATE_COLUMNS as readonly string[]).includes(val);
}

/** Normalize any raw preference payload so `object_id` stays locked first, locked columns stay <= 3 and contiguous left, and every column appears exactly once. */
export function normalizeLocateColumnPrefs(raw: unknown): LocateColumnPrefs {
    const fallback: LocateColumnPrefs = {
        order: [...DEFAULT_LOCATE_COLUMNS],
        locked: ["object_id"],
    };
    if (!raw || typeof raw !== "object") return fallback;

    const candidate = raw as { order?: unknown; locked?: unknown };
    const rawOrder = Array.isArray(candidate.order) ? candidate.order.filter(isLocateColumnKey) : [];
    const seenOrder = new Set<LocateColumnKey>(["object_id"]);
    const dedupedRest: LocateColumnKey[] = [];
    for (const k of rawOrder) {
        if (!seenOrder.has(k)) {
            seenOrder.add(k);
            dedupedRest.push(k);
        }
    }
    for (const k of DEFAULT_LOCATE_COLUMNS) {
        if (!seenOrder.has(k)) {
            seenOrder.add(k);
            dedupedRest.push(k);
        }
    }

    const rawLocked = Array.isArray(candidate.locked) ? candidate.locked.filter(isLocateColumnKey) : [];
    const lockedSet = new Set<LocateColumnKey>(["object_id"]);
    for (const k of rawLocked) {
        if (lockedSet.size >= MAX_LOCKED_COLUMNS) break;
        lockedSet.add(k);
    }

    const fullOrder: LocateColumnKey[] = ["object_id", ...dedupedRest];
    const orderedLocked = fullOrder.filter((k) => lockedSet.has(k));
    const orderedUnlocked = fullOrder.filter((k) => !lockedSet.has(k));
    return {
        order: [...orderedLocked, ...orderedUnlocked],
        locked: orderedLocked,
    };
}

export function loadLocateColumnPrefs(): LocateColumnPrefs {
    try {
        const raw = window.localStorage.getItem(STORAGE_KEY);
        if (!raw) return normalizeLocateColumnPrefs(null);
        return normalizeLocateColumnPrefs(JSON.parse(raw));
    } catch {
        return normalizeLocateColumnPrefs(null);
    }
}

export function saveLocateColumnPrefs(prefs: LocateColumnPrefs): void {
    try {
        window.localStorage.setItem(STORAGE_KEY, JSON.stringify(prefs));
    } catch {
        /* ignore storage quota errors */
    }
}

export function resetLocateColumnPrefs(): LocateColumnPrefs {
    try {
        window.localStorage.removeItem(STORAGE_KEY);
    } catch {
        /* ignore */
    }
    return normalizeLocateColumnPrefs(null);
}

export function isDefaultLocateColumnPrefs(prefs: LocateColumnPrefs): boolean {
    return (
        prefs.locked.length === 1 &&
        prefs.locked[0] === "object_id" &&
        prefs.order.length === DEFAULT_LOCATE_COLUMNS.length &&
        prefs.order.every((k, idx) => k === DEFAULT_LOCATE_COLUMNS[idx])
    );
}

/** Toggle left-pinning for a non-UID column while enforcing `MAX_LOCKED_COLUMNS` and contiguous left placement. */
export function toggleLockedColumn(prefs: LocateColumnPrefs, key: LocateColumnKey): { prefs: LocateColumnPrefs; limitReached: boolean } {
    if (key === "object_id") {
        return { prefs, limitReached: false };
    }
    const currentlyLocked = prefs.locked.includes(key);
    if (!currentlyLocked && prefs.locked.length >= MAX_LOCKED_COLUMNS) {
        return { prefs, limitReached: true };
    }
    const nextLocked = currentlyLocked ? prefs.locked.filter((k) => k !== key) : [...prefs.locked, key];
    const lockedSet = new Set(nextLocked);
    const orderedLocked: LocateColumnKey[] = ["object_id", ...nextLocked.filter((k) => k !== "object_id")];
    const orderedUnlocked = prefs.order.filter((k) => !lockedSet.has(k));
    return {
        prefs: {
            order: [...orderedLocked, ...orderedUnlocked],
            locked: orderedLocked,
        },
        limitReached: false,
    };
}

/** Reorder two unlocked columns; locked columns cannot be moved or displaced. */
export function reorderUnlockedColumn(
    prefs: LocateColumnPrefs,
    sourceKey: LocateColumnKey | null,
    targetKey: LocateColumnKey,
): LocateColumnPrefs {
    if (!sourceKey || sourceKey === targetKey) return prefs;
    if (prefs.locked.includes(sourceKey) || prefs.locked.includes(targetKey)) return prefs;
    const fromIdx = prefs.order.indexOf(sourceKey);
    const toIdx = prefs.order.indexOf(targetKey);
    if (fromIdx === -1 || toIdx === -1) return prefs;
    const nextOrder = [...prefs.order];
    const [moved] = nextOrder.splice(fromIdx, 1);
    nextOrder.splice(toIdx, 0, moved);
    return {
        ...prefs,
        order: nextOrder,
    };
}

// In-memory Locate session snapshot (kept strictly in JS heap — never persisted to localStorage)
// so browser Back after Set/Modify Attribute, Access Grant, or Export restores the active search.
let locateSessionMemoryCache: unknown = null;

export function getLocateSessionCache<T>(): T | null {
    return (locateSessionMemoryCache as T | null) ?? null;
}

export function setLocateSessionCache<T>(value: T | null): void {
    locateSessionMemoryCache = value;
}

export function clearLocateSessionCache(): void {
    locateSessionMemoryCache = null;
}
