import { ReloadOutlined, SettingOutlined } from "@ant-design/icons";
import { Alert, Button, Card, Col, Drawer, Form, Grid, Input, Row, Select, Space, Splitter, Typography } from "antd";
import React, { useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useOutletContext } from "react-router-dom";
import type { LayoutOutletContext } from "../layout/NonFipsRoute";
import { useAuth } from "../../contexts/useAuth";
import { type CryptoVerb, type StudioHandoff, findCounterpartKeyUid, getKeyCapabilities } from "../../utils/keyCapabilities";
import {
    type LocateColumnKey,
    type LocateColumnPrefs,
    MAX_LOCKED_COLUMNS,
    getLocateSessionCache,
    isDefaultLocateColumnPrefs,
    loadLocateColumnPrefs,
    locateHasMore,
    mapWithLocateConcurrency,
    reorderUnlockedColumn,
    resetLocateColumnPrefs,
    saveLocateColumnPrefs,
    setLocateSessionCache,
    toggleLockedColumn,
} from "../../utils/locateColumns";
import { getNoTTLVRequest, postNoTTLVRequest, sendKmipRequest } from "../../utils/utils";
import * as wasm from "../../wasm/pkg";
import { LocateDetailPanel, type LocateLifecycleHandlers } from "../locate/LocateDetailPanel";
import { LocateLifecycleDialog, type PendingLifecycleDialog } from "../locate/LocateLifecycleDialog";
import { LocateResultsTable, type TableQueryChangePayload, type UidSortOrder } from "../locate/LocateResultsTable";
import {
    type ActiveColumnFilters,
    type LocateObjectRow,
    type LocatePanelTab,
    isObjectDisabled,
    normalizeLocateState,
    pairedKeyUid,
    rowMatchesColumnFilters,
    rowToObjectSummary,
} from "../locate/locateTypes";

/** Structured outcome of a Locate run — rendered through i18n (avoids string-splicing display text). */
type LocateResult = { kind: "located"; count: number } | { kind: "message"; text: string } | { kind: "error"; text: string };

/** Attribute keys fetched for every located row — sourced from WASM (single source of truth).
 *  Lazily initialised on first access so the WASM module is guaranteed to be
 *  ready (eager module-level evaluation can race with async WASM loading). */
let _enrichAttributeKeysCache: string[] | null = null;

/** Hardcoded fallback for enrich attribute keys when WASM is not available.
 *  Must stay in sync with `LOCATE_ENRICH_ATTRIBUTE_KEYS` in
 *  `crate/clients/client_utils/src/attributes_utils.rs`. */
const ENRICH_ATTRIBUTE_KEYS_FALLBACK: string[] = [
    "object_type",
    "state",
    "tags",
    "user_tags",
    "vendor_attributes",
    "cryptographic_algorithm",
    "cryptographic_length",
    "key_format_type",
    "public_key_id",
    "private_key_id",
    "certificate_id",
    "initial_date",
    "activation_date",
    "archive_date",
    "original_creation_date",
    "rotate_date",
    "rotate_name",
    "rotate_interval",
    "rotate_offset",
    "rotate_generation",
];

function withRequiredEnrichKeys(keys: string[]): string[] {
    return Array.from(new Set([...keys, "vendor_attributes", "public_key_id", "private_key_id", "certificate_id"]));
}

function getEnrichAttributeKeys(): string[] {
    if (_enrichAttributeKeysCache === null || _enrichAttributeKeysCache.length === 0) {
        try {
            const keys = wasm.get_locate_enrich_attribute_keys();
            if (Array.isArray(keys) && keys.length > 0) {
                _enrichAttributeKeysCache = withRequiredEnrichKeys(keys as string[]);
            }
        } catch {
            // WASM not ready yet; will retry on next call
        }
    }
    return _enrichAttributeKeysCache && _enrichAttributeKeysCache.length > 0 ? _enrichAttributeKeysCache : ENRICH_ATTRIBUTE_KEYS_FALLBACK;
}

interface LocateFormData {
    tags?: string[];
    cryptographicAlgorithm?: string;
    cryptographicLength?: number;
    keyFormatType?: string;
    objectType?: string;
    publicKeyId?: string;
    privateKeyId?: string;
    certificateId?: string;
    vendorAttributes?: string[];
    dateRanges?: string[];
    state?: string;
}

type AlgoOption = { value: string; label: string };

const LOCATE_ENRICH_DEFAULT_PAGE_SIZE = 50;
const LOCATE_REQUEST_TIMEOUT_MS = 30_000;
/** Identifiers asked per Locate request: the server returns at most 1000 per request. */
const LOCATE_BATCH_SIZE = 1000;
/** Minimum results container width required for the side-by-side Splitter (360 table + 320 panel). */
const MIN_SPLITTER_RESULTS_WIDTH = 680;

interface CachedLocateSession {
    hasSearched: boolean;
    loadedBatches: number;
    submittedValues: LocateFormData;
    draftFormValues: LocateFormData;
    objects?: LocateObjectRow[];
    result?: LocateResult;
    canLoadMore: boolean;
    quickFilter: string;
    selectedUid: string | null;
    activeTab: LocatePanelTab;
    currentPage: number;
    pageSize: number;
}

/** One Locate batch turned into table rows; `returned` counts the raw identifiers, the next offset step. */
type LocateBatch = { rows: LocateObjectRow[]; returned: number; hasMore: boolean };
type LocateBatchFetcher = (offset: number) => Promise<LocateBatch>;

const LocateForm: React.FC = () => {
    const { t } = useTranslation(["locate", "common"]);
    const NO_FILTER: AlgoOption = { value: "", label: t("noFilter") };
    const initialSession = useMemo(() => getLocateSessionCache<CachedLocateSession>(), []);
    const [form] = Form.useForm<LocateFormData>();
    const [isLoading, setIsLoading] = useState(false);
    const [result, setResult] = useState<LocateResult | undefined>(() => initialSession?.result);
    const [cryptoAlgorithms, setCryptoAlgorithms] = useState<AlgoOption[]>([]);
    const [keyFormatTypes, setKeyFormatTypes] = useState<AlgoOption[]>([]);
    const [objectTypes, setObjectTypes] = useState<AlgoOption[]>([]);
    const [objectStates, setObjectStates] = useState<AlgoOption[]>([]);
    type LocatedRow = LocateObjectRow;
    const [objects, setObjects] = useState<LocatedRow[] | undefined>(() => initialSession?.objects);
    const normalizeState = (s?: string) => (s || "").toLowerCase().replace(/\s+/g, "").replace(/-/g, "");
    const stateEnumToName = (v: unknown): string | undefined => {
        if (v == null) return undefined;
        const s = String(v);
        const n = Number(s);
        if (!Number.isNaN(n)) {
            switch (n) {
                case 1:
                    return "Pre-Active";
                case 2:
                    return "Active";
                case 3:
                    return "Deactivated";
                case 4:
                    return "Compromised";
                case 5:
                    return "Destroyed";
                case 6:
                    return "Destroyed Compromised";
                default:
                    return s;
            }
        }
        // If s already a textual state (possibly with hyphen), return as-is
        return s;
    };
    const { serverUrl } = useAuth();
    const isFips = useOutletContext<LayoutOutletContext | undefined>()?.isFips ?? true;
    const screens = Grid.useBreakpoint();
    const responseRef = useRef<HTMLDivElement>(null);
    const resultsAreaRef = useRef<HTMLDivElement>(null);
    const pendingSearchScrollRef = useRef(false);

    // Master-Detail workspace & column preferences state
    const [columnPrefs, setColumnPrefs] = useState<LocateColumnPrefs>(() => loadLocateColumnPrefs());
    const [customizingColumns, setCustomizingColumns] = useState(false);
    const [quickFilter, setQuickFilter] = useState(() => initialSession?.quickFilter ?? "");
    const deferredQuickFilter = useDeferredValue(quickFilter);
    const [currentPage, setCurrentPage] = useState(() => initialSession?.currentPage ?? 1);
    const [pageSize, setPageSize] = useState(() => initialSession?.pageSize ?? LOCATE_ENRICH_DEFAULT_PAGE_SIZE);
    const [selectedUid, setSelectedUid] = useState<string | null>(() => initialSession?.selectedUid ?? null);
    const [activeTab, setActiveTab] = useState<LocatePanelTab>(() => initialSession?.activeTab ?? "crypto");
    const [panelVerb, setPanelVerb] = useState<CryptoVerb | undefined>(undefined);
    const [panelHandoff, setPanelHandoff] = useState<StudioHandoff | null>(null);
    const [refreshVersion, setRefreshVersion] = useState(0);
    const [pendingDialog, setPendingDialog] = useState<PendingLifecycleDialog | null>(null);
    const [rekeyNewUidBySource, setRekeyNewUidBySource] = useState<Record<string, string>>({});
    const [hasColumnFilters, setHasColumnFilters] = useState(false);
    const [activeColumnFilters, setActiveColumnFilters] = useState<ActiveColumnFilters>({});
    const [hasAttributeSort, setHasAttributeSort] = useState(false);
    const [uidSortOrder, setUidSortOrder] = useState<UidSortOrder>(null);
    const [enrichProgress, setEnrichProgress] = useState<{ done: number; total: number } | null>(null);
    const [measuredResultsWidth, setMeasuredResultsWidth] = useState<number>(0);
    const [hasSearched, setHasSearched] = useState(() => Boolean(initialSession?.hasSearched));
    const [loadedBatches, setLoadedBatches] = useState(() => initialSession?.loadedBatches ?? 1);
    const [submittedValues, setSubmittedValues] = useState<LocateFormData>(() => initialSession?.submittedValues ?? {});
    const draftFormValuesRef = useRef<LocateFormData>(initialSession?.draftFormValues ?? initialSession?.submittedValues ?? {});
    const enrichAbortRef = useRef<AbortController | null>(null);
    const fullEnrichRunningRef = useRef(false);
    const didAutoRestoreRef = useRef(false);
    const isRestoringRef = useRef(Boolean(initialSession?.hasSearched));
    const pendingLoadMoreRef = useRef(false);
    const searchRunIdRef = useRef(0);
    const objectsRef = useRef<LocatedRow[] | undefined>(objects);
    objectsRef.current = objects;
    const currentPageRef = useRef(currentPage);
    currentPageRef.current = currentPage;
    const pageSizeRef = useRef(pageSize);
    pageSizeRef.current = pageSize;
    const quickFilterRef = useRef(quickFilter);
    quickFilterRef.current = quickFilter;
    const hasColumnFiltersRef = useRef(hasColumnFilters);
    hasColumnFiltersRef.current = hasColumnFilters;
    const hasAttributeSortRef = useRef(hasAttributeSort);
    hasAttributeSortRef.current = hasAttributeSort;
    const uidSortOrderRef = useRef<UidSortOrder>(uidSortOrder);
    uidSortOrderRef.current = uidSortOrder;
    const selectedUidRef = useRef<string | null>(selectedUid);
    selectedUidRef.current = selectedUid;

    // How to fetch the next Locate batch of the current search, and from which offset.
    const nextBatchRef = useRef<{ fetchBatch: LocateBatchFetcher; offset: number } | undefined>(undefined);
    const [canLoadMore, setCanLoadMore] = useState(() => initialSession?.canLoadMore ?? false);
    const [isLoadingMore, setIsLoadingMore] = useState(false);

    useEffect(() => {
        const toRestore = initialSession?.draftFormValues ?? initialSession?.submittedValues;
        if (toRestore) {
            form.setFieldsValue(toRestore);
        }
    }, [form, initialSession]);

    useEffect(() => {
        if (!hasSearched && !objects && !result) return;
        setLocateSessionCache<CachedLocateSession>({
            hasSearched,
            loadedBatches,
            submittedValues,
            draftFormValues: draftFormValuesRef.current,
            objects,
            result,
            canLoadMore,
            quickFilter,
            selectedUid,
            activeTab,
            currentPage,
            pageSize,
        });
    }, [
        activeTab,
        canLoadMore,
        currentPage,
        hasSearched,
        loadedBatches,
        objects,
        pageSize,
        quickFilter,
        result,
        selectedUid,
        submittedValues,
    ]);

    useEffect(() => {
        return () => {
            enrichAbortRef.current?.abort();
        };
    }, []);

    useEffect(() => {
        const el = resultsAreaRef.current;
        if (!el) return;
        const updateWidth = () => {
            const w = el.getBoundingClientRect().width;
            if (w > 0) setMeasuredResultsWidth(w);
        };
        updateWidth();
        const ro = new ResizeObserver(updateWidth);
        ro.observe(el);
        return () => ro.disconnect();
    }, [result]);

    const effectiveResultsWidth =
        measuredResultsWidth > 0 ? measuredResultsWidth : Math.max(0, window.innerWidth - (screens.lg ? 280 : 48));
    const canFitSplit = effectiveResultsWidth >= MIN_SPLITTER_RESULTS_WIDTH;

    // Close detail panel on Escape when focus is NOT in an editable field and no AntD overlay is open.
    useEffect(() => {
        if (!selectedUid) return;
        const onKeyDown = (e: KeyboardEvent) => {
            if (e.key !== "Escape") return;
            const active = (e.target as Element | null) ?? document.activeElement;
            if (
                active instanceof HTMLInputElement ||
                active instanceof HTMLTextAreaElement ||
                (active instanceof HTMLElement && active.isContentEditable)
            ) {
                return;
            }
            const openOverlay = document.querySelector(
                ".ant-modal-wrap:not([style*='display: none']), .ant-popover:not(.ant-popover-hidden), .ant-dropdown:not(.ant-dropdown-hidden), .ant-select-dropdown:not(.ant-select-dropdown-hidden)",
            );
            if (openOverlay) return;
            setSelectedUid(null);
        };
        window.addEventListener("keydown", onKeyDown);
        return () => window.removeEventListener("keydown", onKeyDown);
    }, [selectedUid]);

    // Scroll to results ONLY after a search completes, never after row actions (Archive, Activate, Revoke, etc.).
    useEffect(() => {
        if (result && pendingSearchScrollRef.current && responseRef.current) {
            pendingSearchScrollRef.current = false;
            responseRef.current.scrollIntoView({ behavior: "smooth" });
        }
    }, [result]);

    useEffect(() => {
        try {
            const algos = wasm.get_crypto_algorithms() as AlgoOption[];
            if (Array.isArray(algos)) setCryptoAlgorithms(algos);
        } catch {
            /* ignore if WASM not ready */
        }
        try {
            const kf = wasm.get_key_format_types() as AlgoOption[];
            if (Array.isArray(kf)) setKeyFormatTypes(kf);
        } catch {
            /* ignore if WASM not ready */
        }
        try {
            const ot = wasm.get_object_types() as AlgoOption[];
            if (Array.isArray(ot)) setObjectTypes(ot);
        } catch {
            /* ignore if WASM not ready */
        }
        try {
            const os = wasm.get_object_states() as AlgoOption[];
            if (Array.isArray(os)) setObjectStates(os);
        } catch {
            /* ignore if WASM not ready */
        }
        // Eagerly populate the enrich-attribute-keys cache so the Locate results
        // table can resolve Type, Algorithm, Length, and Format columns on the
        // first search without racing with WASM initialisation.
        try {
            const keys = wasm.get_locate_enrich_attribute_keys();
            if (Array.isArray(keys) && keys.length > 0) {
                _enrichAttributeKeysCache = withRequiredEnrichKeys(keys as string[]);
            }
        } catch {
            /* ignore if WASM not ready; fallback constant will be used */
        }
    }, [serverUrl]);

    // normalization helpers
    const normalizeKeyFormatType = (s: string) => s.toLowerCase().replace(/\s+|[-_]/g, "");

    // Utility: parse WASM/Get response into a plain record
    const extractMeta = (parsed: unknown): Record<string, unknown> => {
        if (parsed instanceof Map) return Object.fromEntries(parsed as Map<string, unknown>);
        return (parsed || {}) as Record<string, unknown>;
    };

    const enrichRowsWithProgress = useCallback(
        async (targetRows: LocatedRow[], trackProgress: boolean): Promise<void> => {
            const pending = targetRows.filter((row) => row.meta === undefined);
            if (pending.length === 0) return;

            enrichAbortRef.current?.abort();
            const controller = new AbortController();
            enrichAbortRef.current = controller;
            if (trackProgress) {
                fullEnrichRunningRef.current = true;
                setEnrichProgress({ done: 0, total: pending.length });
            }

            let completed = 0;
            try {
                for (let idx = 0; idx < pending.length; idx += 8) {
                    if (controller.signal.aborted) break;
                    const slice = pending.slice(idx, idx + 8);
                    const batch = await mapWithLocateConcurrency(
                        slice,
                        async (row) => {
                            try {
                                const request = wasm.get_attributes_ttlv_request(row.object_id);
                                const response = await sendKmipRequest(request, serverUrl, {
                                    timeoutMs: LOCATE_REQUEST_TIMEOUT_MS,
                                    signal: controller.signal,
                                });
                                if (response && !controller.signal.aborted) {
                                    const meta = extractMeta(
                                        await wasm.parse_get_attributes_ttlv_response(response, getEnrichAttributeKeys()),
                                    );
                                    return {
                                        ...row,
                                        attributes: { ObjectType: meta["object_type"] as string | undefined },
                                        state: stateEnumToName(meta["state"]) || row.state,
                                        meta,
                                    } as LocatedRow;
                                }
                            } catch (error) {
                                if (!(error instanceof DOMException && error.name === "AbortError")) {
                                    console.error(`Error fetching Get for ${row.object_id}:`, error);
                                }
                            }
                            return row;
                        },
                        controller.signal,
                    );
                    if (controller.signal.aborted || batch.length === 0) break;
                    completed += batch.length;
                    const byId = new Map(batch.map((row) => [row.object_id, row]));
                    setObjects((current) => current?.map((row) => byId.get(row.object_id) || row));
                    if (trackProgress) {
                        setEnrichProgress({ done: completed, total: pending.length });
                    }
                }
            } finally {
                if (enrichAbortRef.current === controller) {
                    fullEnrichRunningRef.current = false;
                    setEnrichProgress(null);
                }
            }
        },
        [serverUrl],
    );

    const enrichVisibleRows = useCallback(
        async (rows: LocatedRow[]): Promise<void> => {
            // Never interrupt an active full-list enrichment on page change or UID sort (R4).
            if (fullEnrichRunningRef.current) return;
            await enrichRowsWithProgress(rows, false);
        },
        [enrichRowsWithProgress],
    );

    const requestFullEnrichIfNeeded = useCallback(() => {
        const list = objectsRef.current;
        if (!list || !list.some((r) => r.meta === undefined)) return;
        void enrichRowsWithProgress(list, true);
    }, [enrichRowsWithProgress]);

    // Utility: build state lookup from /access/owned
    const getOwnedStateMap = async (serverUrl: string): Promise<Map<string, string>> => {
        const stateById = new Map<string, string>();
        const owned = await getNoTTLVRequest("/access/owned", serverUrl);
        if (Array.isArray(owned)) {
            (owned as Array<{ object_id: string; state?: unknown }>).forEach((o) => {
                if (o.object_id) {
                    const s = stateEnumToName(o.state);
                    if (s) stateById.set(o.object_id, s);
                }
            });
        }
        return stateById;
    };

    // Utility: supplement missing state from owned
    const supplementStateFromOwned = async (rows: LocatedRow[], serverUrl: string): Promise<LocatedRow[]> => {
        try {
            const stateById = await getOwnedStateMap(serverUrl);
            return rows.map((row) => ({
                ...row,
                state: row.state || stateEnumToName(stateById.get(row.object_id)),
            }));
        } catch {
            return rows;
        }
    };

    // KMIP Locate helper: one batch of at most LOCATE_BATCH_SIZE identifiers from `offsetItems`
    const runKmipLocate = async (
        values: LocateFormData,
        cryptographicAlgorithm: string | undefined,
        keyFormatType: string | undefined,
        objectType: string | undefined,
        serverUrl: string,
        offsetItems = 0,
    ): Promise<{ ids: string[]; hasMore: boolean }> => {
        const req = wasm.locate_ttlv_request({
            tags: values.tags,
            cryptographic_algorithm: cryptographicAlgorithm,
            cryptographic_length: values.cryptographicLength,
            key_format_type: keyFormatType,
            object_type: objectType,
            public_key_id: values.publicKeyId,
            private_key_id: values.privateKeyId,
            certificate_id: values.certificateId,
            vendor_attributes: values.vendorAttributes,
            date_ranges: values.dateRanges,
            maximum_items: LOCATE_BATCH_SIZE,
            offset_items: offsetItems,
        });
        const respStr = await sendKmipRequest(req, serverUrl, { timeoutMs: LOCATE_REQUEST_TIMEOUT_MS });
        if (!respStr) return { ids: [], hasMore: false };
        const resp = await wasm.parse_locate_ttlv_response(respStr);
        const ids = Array.isArray(resp.UniqueIdentifier) ? (resp.UniqueIdentifier as string[]) : [];
        return { ids, hasMore: locateHasMore(ids.length, LOCATE_BATCH_SIZE, resp.LocatedItems) };
    };

    // Fetch up to `targetBatches` batches (used on return restore when Load more had loaded > 1 batch — S1).
    const collectBatches = async (
        fetchBatch: LocateBatchFetcher,
        firstBatch: LocateBatch,
        targetBatches: number,
        isStale: () => boolean,
    ): Promise<{ rows: LocateObjectRow[]; nextOffset: number; hasMore: boolean; countBatches: number }> => {
        let rows = firstBatch.rows;
        let nextOffset = firstBatch.returned;
        let hasMore = firstBatch.hasMore;
        let countBatches = 1;
        while (countBatches < targetBatches && hasMore) {
            const extra = await fetchBatch(nextOffset);
            if (isStale()) return { rows, nextOffset, hasMore, countBatches };
            const seen = new Set(rows.map((r) => r.object_id));
            rows = [...rows, ...extra.rows.filter((r) => !seen.has(r.object_id))];
            nextOffset += extra.returned;
            hasMore = extra.hasMore;
            countBatches += 1;
        }
        return { rows, nextOffset, hasMore, countBatches };
    };

    const sliceVisiblePage = (rows: LocatedRow[], page: number, size: number, sortOrder: UidSortOrder): LocatedRow[] => {
        const ordered =
            sortOrder === "ascend"
                ? [...rows].sort((a, b) => a.object_id.localeCompare(b.object_id))
                : sortOrder === "descend"
                  ? [...rows].sort((a, b) => b.object_id.localeCompare(a.object_id))
                  : rows;
        const start = (page - 1) * size;
        return ordered.slice(start, start + size);
    };

    const commitLocatedList = (
        rows: LocateObjectRow[],
        opts: {
            fetchBatch?: LocateBatchFetcher;
            nextOffset?: number;
            hasMore?: boolean;
            countBatches?: number;
            restore?: CachedLocateSession;
        },
    ) => {
        const hasMore = Boolean(opts.hasMore && opts.fetchBatch);
        nextBatchRef.current =
            hasMore && opts.fetchBatch ? { fetchBatch: opts.fetchBatch, offset: opts.nextOffset ?? rows.length } : undefined;
        setCanLoadMore(hasMore);
        setLoadedBatches(opts.countBatches ?? 1);
        objectsRef.current = rows;
        setObjects(rows);
        setResult({ kind: "located", count: rows.length });

        // Use current live page/filter/sort/selection so actions taken while return-refresh is in flight are preserved (T3).
        const targetSize = pageSizeRef.current;
        const maxPage = Math.max(1, Math.ceil(rows.length / targetSize));
        const desiredPage = opts.restore ? currentPageRef.current : 1;
        const clampedPage = Math.min(desiredPage, maxPage);
        if (clampedPage !== currentPageRef.current) {
            currentPageRef.current = clampedPage;
            setCurrentPage(clampedPage);
        }

        const liveSelectedUid = selectedUidRef.current;
        if (opts.restore && liveSelectedUid && !rows.some((r) => r.object_id === liveSelectedUid)) {
            selectedUidRef.current = null;
            setSelectedUid(null);
        }

        if (quickFilterRef.current.trim() !== "" || hasColumnFiltersRef.current || hasAttributeSortRef.current) {
            void enrichRowsWithProgress(rows, true);
        } else {
            const pageSlice = sliceVisiblePage(rows, clampedPage, targetSize, uidSortOrderRef.current);
            const selectedRowInList = liveSelectedUid ? rows.find((r) => r.object_id === liveSelectedUid) : undefined;
            const toEnrich =
                selectedRowInList && !pageSlice.some((r) => r.object_id === selectedRowInList.object_id)
                    ? [selectedRowInList, ...pageSlice]
                    : pageSlice;
            void enrichVisibleRows(toEnrich);
        }

        // If the user clicked "Load more" while return-refresh was still in flight, execute it now (U2).
        isRestoringRef.current = false;
        if (pendingLoadMoreRef.current) {
            pendingLoadMoreRef.current = false;
            if (nextBatchRef.current) {
                void loadMore();
            } else {
                setIsLoadingMore(false);
            }
        }
    };

    const loadMore = async () => {
        const next = nextBatchRef.current;
        if (!next) {
            if (isRestoringRef.current) {
                pendingLoadMoreRef.current = true;
                setIsLoadingMore(true);
            }
            return;
        }
        const runIdAtStart = searchRunIdRef.current;
        setIsLoadingMore(true);
        try {
            const batch = await next.fetchBatch(next.offset);
            if (nextBatchRef.current !== next || searchRunIdRef.current !== runIdAtStart) return;
            // Read current rows AFTER await so concurrent edits (Disable, Archive, Revoke, page change) are preserved (S3).
            const latestRows = objectsRef.current ?? [];
            const known = new Set(latestRows.map((row) => row.object_id));
            const added = batch.rows.filter((row) => !known.has(row.object_id));
            const mergedNow = [...latestRows, ...added];
            objectsRef.current = mergedNow;
            nextBatchRef.current = batch.hasMore ? { fetchBatch: next.fetchBatch, offset: next.offset + batch.returned } : undefined;
            setCanLoadMore(batch.hasMore);
            setLoadedBatches((n) => n + 1);
            setObjects((prev) => {
                const base = prev ?? [];
                const seen = new Set(base.map((r) => r.object_id));
                return [...base, ...batch.rows.filter((r) => !seen.has(r.object_id))];
            });
            setResult({ kind: "located", count: mergedNow.length });
            // Enrich newly appended rows on active filter/sort (R5), or enrich the currently visible sorted page slice (S3, T2).
            if (quickFilterRef.current.trim() !== "" || hasColumnFiltersRef.current || hasAttributeSortRef.current) {
                void enrichRowsWithProgress(mergedNow, true);
            } else {
                void enrichVisibleRows(sliceVisiblePage(mergedNow, currentPageRef.current, pageSizeRef.current, uidSortOrderRef.current));
            }
        } catch (e) {
            if (searchRunIdRef.current === runIdAtStart) {
                setResult({ kind: "error", text: t("errorLocatingObject", { error: String(e) }) });
            }
        } finally {
            setIsLoadingMore(false);
        }
    };

    // Owned-fallback without criteria
    const ownedFallbackNoCriteria = async (serverUrl: string): Promise<LocatedRow[]> => {
        const owned = await getNoTTLVRequest("/access/owned", serverUrl);
        if (!Array.isArray(owned)) return [];
        return (owned as Array<{ object_id?: string; state?: unknown }>)
            .filter((object): object is { object_id: string; state?: unknown } => Boolean(object.object_id))
            .map((object) => ({ object_id: object.object_id, state: stateEnumToName(object.state) }));
    };

    const executeSearch = async (values: LocateFormData, restore?: CachedLocateSession) => {
        const mySearchId = ++searchRunIdRef.current;
        const isStaleSearch = () => mySearchId !== searchRunIdRef.current;
        enrichAbortRef.current?.abort();
        fullEnrichRunningRef.current = false;
        setEnrichProgress(null);
        setHasSearched(true);
        if (!restore) {
            isRestoringRef.current = false;
            pendingLoadMoreRef.current = false;
            setIsLoadingMore(false);
            pendingSearchScrollRef.current = true;
            setIsLoading(true);
            setResult(undefined);
            setObjects(undefined);
            objectsRef.current = undefined;
            setSelectedUid(null);
            selectedUidRef.current = null;
            setCurrentPage(1);
            currentPageRef.current = 1;
            setHasColumnFilters(false);
            hasColumnFiltersRef.current = false;
            setActiveColumnFilters({});
            setHasAttributeSort(false);
            hasAttributeSortRef.current = false;
            setUidSortOrder(null);
            uidSortOrderRef.current = null;
            setLoadedBatches(1);
            nextBatchRef.current = undefined;
            setCanLoadMore(false);
        }
        try {
            // unauthenticated attempt allowed only when auth method is None
            const norm = (s?: string) => (s && s.trim() !== "" ? s : undefined);
            const keyFormatType = norm(values.keyFormatType);
            const cryptographicAlgorithm = norm(values.cryptographicAlgorithm);
            const objectType = norm(values.objectType);
            const stateVal = norm(values.state);

            // no-op helpers pruned: Locate handles tags & other criteria server-side

            // State-specific search: intersect Locate results with owned-by-state list,
            // but always include HSM keys (hsm:: prefix) from KMIP Locate since
            // /access/owned may not list them on older servers.
            if (stateVal) {
                try {
                    const owned = await getNoTTLVRequest("/access/owned", serverUrl);
                    type OwnedEntry = { object_id?: string; state?: unknown };
                    const ownedList: OwnedEntry[] = Array.isArray(owned) ? (owned as OwnedEntry[]) : [];
                    const mappedOwnedRaw = ownedList.map((o) => ({ id: o.object_id, state: stateEnumToName(o.state) }));
                    const mappedOwned = mappedOwnedRaw.filter((o) => typeof o.id === "string") as Array<{ id: string; state?: string }>;
                    const target = normalizeState(stateVal);
                    const ownedFiltered = mappedOwned.filter((o) => normalizeState(o.state) === target);

                    const hasOtherCriteria = Boolean(
                        (values.tags && values.tags.length) ||
                        cryptographicAlgorithm ||
                        values.cryptographicLength != null ||
                        keyFormatType ||
                        objectType ||
                        values.publicKeyId ||
                        values.privateKeyId ||
                        values.certificateId ||
                        values.vendorAttributes?.length ||
                        values.dateRanges?.length,
                    );

                    // Always run KMIP Locate to capture HSM keys that may not appear in /access/owned
                    const located = await runKmipLocate(values, cryptographicAlgorithm, keyFormatType, objectType, serverUrl);
                    const locatedIds = located.ids;
                    // HSM keys from Locate are always Active; include them even if not in owned set
                    const hsmLocatedIds = locatedIds.filter((id) => /^hsm[0-9]*::/.test(id));
                    const ownedIds = new Set(ownedFiltered.map((o) => o.id));

                    if (!hasOtherCriteria) {
                        // Enrich state-only results so Type and Key Format Type are available
                        const enriched = await mapWithLocateConcurrency(ownedFiltered, async (o) => {
                            const uid = o.id;
                            try {
                                const getReq = wasm.get_attributes_ttlv_request(uid);
                                const getRespStr = await sendKmipRequest(getReq, serverUrl, { timeoutMs: LOCATE_REQUEST_TIMEOUT_MS });
                                if (getRespStr) {
                                    const parsed = await wasm.parse_get_attributes_ttlv_response(getRespStr, getEnrichAttributeKeys());
                                    const m = extractMeta(parsed);
                                    return {
                                        object_id: uid,
                                        attributes: { ObjectType: m["object_type"] as string | undefined },
                                        state: o.state || stateEnumToName(m["state"]),
                                        meta: m,
                                    } as LocatedRow;
                                }
                            } catch (e) {
                                if (e instanceof DOMException && e.name === "AbortError") throw e;
                                console.error(`Error fetching Get for ${uid}:`, e);
                            }
                            return { object_id: uid, state: o.state } as LocatedRow;
                        });
                        // Merge owned-by-state entries with HSM keys from Locate
                        // (HSM keys are always Active, so they match if target is Active)
                        const isActiveTarget = target === normalizeState("Active");
                        if (isActiveTarget) {
                            for (const hsmId of hsmLocatedIds) {
                                if (!ownedIds.has(hsmId)) {
                                    enriched.push({ object_id: hsmId, state: "Active" } as LocatedRow);
                                }
                            }
                        }
                        if (isStaleSearch()) return;
                        commitLocatedList(enriched, { restore });
                        return;
                    }

                    // Intersect Locate results with owned set, but keep HSM keys that Locate found
                    const intersect = (ids: string[]) => ids.filter((id) => ownedIds.has(id) || /^hsm[0-9]*::/.test(id));
                    let locateBatch = (offset: number) =>
                        runKmipLocate(values, cryptographicAlgorithm, keyFormatType, objectType, serverUrl, offset);
                    let firstLocated = located;

                    // Fallback: if KFT provided but intersection is empty, drop KFT server-side and filter locally
                    if (keyFormatType && intersect(locatedIds).length === 0) {
                        try {
                            const withoutKft = (offset: number) =>
                                runKmipLocate(
                                    { ...values, keyFormatType: undefined },
                                    cryptographicAlgorithm,
                                    undefined,
                                    objectType,
                                    serverUrl,
                                    offset,
                                );
                            firstLocated = await withoutKft(0);
                            locateBatch = withoutKft;
                        } catch (e) {
                            console.warn("State+KFT fallback Locate without KFT failed:", e);
                        }
                    }

                    // Enrich only intersection
                    const toRows = async (intersection: string[]): Promise<LocatedRow[]> => {
                        let enriched = await mapWithLocateConcurrency(intersection, async (uid: string) => {
                            try {
                                const getReq = wasm.get_attributes_ttlv_request(uid);
                                const getRespStr = await sendKmipRequest(getReq, serverUrl, { timeoutMs: LOCATE_REQUEST_TIMEOUT_MS });
                                if (getRespStr) {
                                    const parsed = await wasm.parse_get_attributes_ttlv_response(getRespStr, getEnrichAttributeKeys());
                                    const m = extractMeta(parsed);
                                    return {
                                        object_id: uid,
                                        attributes: { ObjectType: m["object_type"] as string | undefined },
                                        state: stateEnumToName(m["state"]) || stateVal,
                                        meta: m,
                                    } as LocatedRow;
                                }
                            } catch (e) {
                                if (e instanceof DOMException && e.name === "AbortError") throw e;
                                console.error(`Error fetching Get for ${uid}:`, e);
                            }
                            return { object_id: uid, state: /^hsm[0-9]*::/.test(uid) ? "Active" : stateVal } as LocatedRow;
                        });
                        // Enforce KFT filter client-side if provided
                        if (keyFormatType) {
                            const target = normalizeKeyFormatType(keyFormatType);
                            enriched = enriched.filter((row) => {
                                const v = row.meta?.["key_format_type"] as string | undefined;
                                return v ? normalizeKeyFormatType(v) === target : false;
                            });
                        }
                        return enriched;
                    };
                    const fetchBatch: LocateBatchFetcher = async (offset) => {
                        const { ids, hasMore } = offset === 0 ? firstLocated : await locateBatch(offset);
                        return { rows: await toRows(intersect(ids)), returned: ids.length, hasMore };
                    };
                    const firstBatch = await fetchBatch(0);
                    if (isStaleSearch()) return;
                    const collected = await collectBatches(fetchBatch, firstBatch, restore?.loadedBatches ?? 1, isStaleSearch);
                    if (isStaleSearch()) return;
                    commitLocatedList(collected.rows, {
                        fetchBatch,
                        nextOffset: collected.nextOffset,
                        hasMore: collected.hasMore,
                        countBatches: collected.countBatches,
                        restore,
                    });
                    return;
                } catch {
                    // Fall back to Locate below
                }
            }
            // Resolve attributes only for the visible table page. A full Locate can
            // return hundreds of objects, so fetching every object at once can stall KMS.
            const fetchGeneral: LocateBatchFetcher = async (offset) => {
                const { ids, hasMore } = await runKmipLocate(values, cryptographicAlgorithm, keyFormatType, objectType, serverUrl, offset);
                const mapped: LocatedRow[] = ids.map((uuid: string) => ({
                    object_id: uuid,
                    attributes: { ObjectType: undefined },
                    state: undefined,
                    meta: undefined,
                }));
                let merged = await supplementStateFromOwned(mapped, serverUrl);
                if (stateVal) {
                    const target = normalizeState(stateVal);
                    merged = merged.filter((row) => normalizeState(row.state) === target);
                }
                const rows = merged.map((row) => ({
                    ...row,
                    state: row.state || (row.object_id.startsWith("hsm::") ? "Active" : undefined),
                }));
                return { rows, returned: ids.length, hasMore };
            };
            const general = await fetchGeneral(0);
            if (isStaleSearch()) return;
            if (general.returned) {
                const collected = await collectBatches(fetchGeneral, general, restore?.loadedBatches ?? 1, isStaleSearch);
                if (isStaleSearch()) return;
                commitLocatedList(collected.rows, {
                    fetchBatch: fetchGeneral,
                    nextOffset: collected.nextOffset,
                    hasMore: collected.hasMore,
                    countBatches: collected.countBatches,
                    restore,
                });
                return;
            } else {
                // No KMIP Locate results with no filters: fallback to /access/owned for a basic listing
                const noCriteria = !(
                    (values.tags && values.tags.length) ||
                    values.cryptographicAlgorithm ||
                    values.cryptographicLength != null ||
                    values.keyFormatType ||
                    values.objectType ||
                    values.publicKeyId ||
                    values.privateKeyId ||
                    values.certificateId ||
                    values.vendorAttributes?.length ||
                    values.dateRanges?.length ||
                    stateVal
                );
                if (noCriteria) {
                    try {
                        const merged = await ownedFallbackNoCriteria(serverUrl);
                        if (isStaleSearch()) return;
                        commitLocatedList(merged, { restore });
                        return;
                    } catch {
                        /* owned fallback failed */
                    }
                }
                // No results returned by Locate: if Key Format Type filter is set, try fallback client-side filtering
                if (keyFormatType) {
                    try {
                        const fetchWithoutKft: LocateBatchFetcher = async (offset) => {
                            const { ids, hasMore } = await runKmipLocate(
                                values,
                                cryptographicAlgorithm,
                                undefined,
                                objectType,
                                serverUrl,
                                offset,
                            );
                            const target = normalizeKeyFormatType(keyFormatType);
                            const enriched = await mapWithLocateConcurrency(ids, async (uid: string) => {
                                try {
                                    const getReq = wasm.get_attributes_ttlv_request(uid);
                                    const getRespStr = await sendKmipRequest(getReq, serverUrl, {
                                        timeoutMs: LOCATE_REQUEST_TIMEOUT_MS,
                                    });
                                    if (getRespStr) {
                                        const parsed = await wasm.parse_get_attributes_ttlv_response(getRespStr, getEnrichAttributeKeys());
                                        const m = extractMeta(parsed);
                                        return {
                                            object_id: uid,
                                            attributes: { ObjectType: m["object_type"] as string | undefined },
                                            state: stateEnumToName(m["state"]),
                                            meta: m,
                                        } as LocatedRow;
                                    }
                                } catch (e) {
                                    if (e instanceof DOMException && e.name === "AbortError") throw e;
                                    console.error(`Error fetching Get for ${uid}:`, e);
                                }
                                return { object_id: uid } as LocatedRow;
                            });
                            let filtered = enriched.filter((row) => {
                                const v = row.meta?.["key_format_type"] as string | undefined;
                                return v ? normalizeKeyFormatType(v) === target : false;
                            });
                            // Merge state from owned endpoint to avoid 'Unknown'
                            try {
                                const owned = await getNoTTLVRequest("/access/owned", serverUrl);
                                const stateById = new Map<string, string>();
                                if (Array.isArray(owned)) {
                                    (owned as Array<{ object_id: string; state?: unknown }>).forEach((o) => {
                                        if (o.object_id) {
                                            const s = stateEnumToName(o.state);
                                            if (s) stateById.set(o.object_id, s);
                                        }
                                    });
                                }
                                filtered = filtered.map((row) => ({
                                    ...row,
                                    state: row.state || stateEnumToName(stateById.get(row.object_id)),
                                }));
                            } catch {
                                /* owned not available, keep as-is */
                            }
                            // Apply state filter if requested
                            if (stateVal) {
                                const targetState = normalizeState(stateVal);
                                filtered = filtered.filter((r) => normalizeState(r.state) === targetState);
                            }
                            return { rows: filtered, returned: ids.length, hasMore };
                        };
                        const firstWithoutKft = await fetchWithoutKft(0);
                        if (isStaleSearch()) return;
                        const collectedWithoutKft = await collectBatches(
                            fetchWithoutKft,
                            firstWithoutKft,
                            restore?.loadedBatches ?? 1,
                            isStaleSearch,
                        );
                        if (isStaleSearch()) return;
                        commitLocatedList(collectedWithoutKft.rows, {
                            fetchBatch: fetchWithoutKft,
                            nextOffset: collectedWithoutKft.nextOffset,
                            hasMore: collectedWithoutKft.hasMore,
                            countBatches: collectedWithoutKft.countBatches,
                            restore,
                        });
                        return;
                    } catch (e) {
                        console.error("Fallback Locate without KFT failed:", e);
                    }
                }
                if (isStaleSearch()) return;
                // Still nothing: show explicit 0 objects
                objectsRef.current = [];
                setObjects([]);
                if (selectedUidRef.current) {
                    selectedUidRef.current = null;
                    setSelectedUid(null);
                }
                setResult({ kind: "located", count: 0 });
            }
            // set by post-filtering to reflect visible rows
        } catch (e) {
            if (isStaleSearch()) return;
            const msg = String(e || "");
            if (msg.startsWith("401:") || msg.startsWith("403:")) {
                setResult({ kind: "message", text: t("authRequired") });
            } else {
                setResult({ kind: "error", text: t("errorLocatingObject", { error: String(e) }) });
            }
        } finally {
            if (!isStaleSearch()) {
                if (restore) {
                    isRestoringRef.current = false;
                    if (pendingLoadMoreRef.current) {
                        pendingLoadMoreRef.current = false;
                        setIsLoadingMore(false);
                    }
                } else {
                    setIsLoading(false);
                }
            }
        }
    };

    const handleFormValuesChange = useCallback((_: unknown, allValues: LocateFormData) => {
        draftFormValuesRef.current = allValues;
        const cached = getLocateSessionCache<CachedLocateSession>();
        if (cached) {
            setLocateSessionCache<CachedLocateSession>({ ...cached, draftFormValues: allValues });
        }
    }, []);

    const onFinish = async (values: LocateFormData) => {
        draftFormValuesRef.current = values;
        setSubmittedValues(values);
        await executeSearch(values);
    };

    // Re-read rows from the server when returning to Locate using the last submitted search criteria (R2, R3, T4).
    useEffect(() => {
        if (didAutoRestoreRef.current || !initialSession?.hasSearched) return;
        didAutoRestoreRef.current = true;
        void executeSearch(initialSession.submittedValues, initialSession);
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, []);

    const handleRefreshRow = useCallback(
        async (uid: string) => {
            try {
                const getReq = wasm.get_attributes_ttlv_request(uid);
                const getRespStr = await sendKmipRequest(getReq, serverUrl, { timeoutMs: LOCATE_REQUEST_TIMEOUT_MS });
                if (getRespStr) {
                    const parsed = await wasm.parse_get_attributes_ttlv_response(getRespStr, getEnrichAttributeKeys());
                    const meta = extractMeta(parsed);
                    setObjects((prev) => {
                        if (!prev) return prev;
                        const exists = prev.some((r) => r.object_id === uid);
                        const updatedRow: LocatedRow = {
                            object_id: uid,
                            attributes: { ObjectType: meta["object_type"] as string | undefined },
                            state: typeof meta["state"] === "string" ? (meta["state"] as string) : stateEnumToName(meta["state"]),
                            meta,
                        };
                        if (!exists) {
                            return [updatedRow, ...prev];
                        }
                        return prev.map((row) =>
                            row.object_id === uid
                                ? {
                                      ...row,
                                      attributes: {
                                          ObjectType: (meta["object_type"] as string | undefined) || row.attributes?.ObjectType,
                                      },
                                      state: updatedRow.state || row.state,
                                      meta,
                                  }
                                : row,
                        );
                    });
                    setRefreshVersion((n) => n + 1);
                }
            } catch {
                /* ignore best-effort row refresh */
            }
        },
        [serverUrl],
    );

    const handleConfirmRekey = useCallback(
        async (row: LocateObjectRow): Promise<string | null> => {
            const isSym = (row.attributes?.ObjectType ?? row.meta?.object_type) === "SymmetricKey";
            const req = isSym ? wasm.rekey_ttlv_request(row.object_id) : wasm.rekey_keypair_ttlv_request(row.object_id);
            const respStr = await sendKmipRequest(req, serverUrl, { timeoutMs: LOCATE_REQUEST_TIMEOUT_MS });
            let newUid: string | null = null;
            if (respStr) {
                if (isSym) {
                    const parsed = (await wasm.parse_rekey_ttlv_response(respStr)) as { UniqueIdentifier?: string };
                    newUid = parsed?.UniqueIdentifier ?? null;
                } else {
                    const parsed = (await wasm.parse_rekey_keypair_ttlv_response(respStr)) as {
                        PrivateKeyUniqueIdentifier?: string;
                    };
                    newUid = parsed?.PrivateKeyUniqueIdentifier ?? null;
                }
            }
            const paired = pairedKeyUid(row);
            await handleRefreshRow(row.object_id);
            if (paired) await handleRefreshRow(paired);
            if (newUid) await handleRefreshRow(newUid);
            setResult({ kind: "message", text: t("actionCompleted") });
            return newUid;
        },
        [handleRefreshRow, serverUrl, t],
    );

    const handleConfirmRevoke = useCallback(
        async (row: LocateObjectRow, reasonCode: string, reasonMessage: string) => {
            const req = wasm.revoke_ttlv_request(row.object_id, reasonMessage, reasonCode);
            await sendKmipRequest(req, serverUrl, { timeoutMs: LOCATE_REQUEST_TIMEOUT_MS });
            const paired = pairedKeyUid(row);
            await handleRefreshRow(row.object_id);
            if (paired) await handleRefreshRow(paired);
            setResult({ kind: "message", text: t("actionCompleted") });
        },
        [handleRefreshRow, serverUrl, t],
    );

    const handleConfirmDestroy = useCallback(
        async (row: LocateObjectRow) => {
            await sendKmipRequest(wasm.destroy_ttlv_request(row.object_id, true), serverUrl, { timeoutMs: LOCATE_REQUEST_TIMEOUT_MS });
            setObjects((prev) => (prev ? prev.filter((r) => r.object_id !== row.object_id) : prev));
            setSelectedUid((prev) => (prev === row.object_id ? null : prev));
            setResult({ kind: "message", text: t("objectDestroyed") });
        },
        [serverUrl, t],
    );

    const lifecycleHandlers: LocateLifecycleHandlers = useMemo(
        () => ({
            onActivate: async (uid: string) => {
                await sendKmipRequest(wasm.activate_ttlv_request(uid), serverUrl, { timeoutMs: LOCATE_REQUEST_TIMEOUT_MS });
                await handleRefreshRow(uid);
                setResult({ kind: "message", text: t("actionCompleted") });
            },
            onToggleDisable: async (row: LocateObjectRow) => {
                const path = isObjectDisabled(row.meta) ? "/keys/enable" : "/keys/disable";
                await postNoTTLVRequest(path, { unique_identifier: row.object_id }, serverUrl);
                await handleRefreshRow(row.object_id);
                setResult({ kind: "message", text: t("actionCompleted") });
            },
            onToggleArchive: async (row: LocateObjectRow) => {
                const isArchived = row.meta?.archive_date != null;
                const req = isArchived ? wasm.recover_ttlv_request(row.object_id) : wasm.archive_ttlv_request(row.object_id);
                await sendKmipRequest(req, serverUrl, { timeoutMs: LOCATE_REQUEST_TIMEOUT_MS });
                await handleRefreshRow(row.object_id);
                setResult({ kind: "message", text: t("actionCompleted") });
            },
            onOpenDialog: (kind, row, returnFocusEl) => {
                setPendingDialog({ kind, row, returnFocusEl });
            },
            onRefreshRow: handleRefreshRow,
        }),
        [handleRefreshRow, serverUrl, t],
    );

    const filteredRows = useMemo(() => {
        const list = objects ?? [];
        const q = deferredQuickFilter.trim().toLowerCase();
        if (!q) return list;
        return list.filter((row) => {
            const haystack = [
                row.object_id,
                row.attributes?.ObjectType ?? (row.meta?.object_type as string | undefined),
                row.meta?.cryptographic_algorithm as string | undefined,
                row.meta?.cryptographic_length != null ? String(row.meta.cryptographic_length) : undefined,
                row.attributes?.KeyFormatType ?? (row.meta?.key_format_type as string | undefined),
                row.state,
            ]
                .filter(Boolean)
                .join(" ")
                .toLowerCase();
            return haystack.includes(q);
        });
    }, [deferredQuickFilter, objects]);

    const columnFilteredRows = useMemo(() => {
        if (!hasColumnFilters) return filteredRows;
        const naLabel = t("common:na");
        return filteredRows.filter((row) => rowMatchesColumnFilters(row, activeColumnFilters, naLabel));
    }, [activeColumnFilters, filteredRows, hasColumnFilters, t]);

    const selectedRow = useMemo(
        () => (selectedUid && objects ? (objects.find((r) => r.object_id === selectedUid) ?? null) : null),
        [objects, selectedUid],
    );

    const handleSelectRow = useCallback(
        (row: LocateObjectRow, requestedTab?: LocatePanelTab) => {
            setSelectedUid(row.object_id);
            setPanelHandoff(null);
            if (row.meta === undefined) {
                void handleRefreshRow(row.object_id);
            }
            if (requestedTab) {
                setActiveTab(requestedTab);
                return;
            }
            const caps = getKeyCapabilities(rowToObjectSummary(row), isFips);
            const normState = normalizeLocateState(row.state);
            if (!caps.disabledReason && caps.verbs.length > 0) {
                setActiveTab("crypto");
                setPanelVerb(caps.primaryVerb ?? caps.verbs[0]);
            } else if (caps.family !== "other" || normState === "Pre-Active" || normState === "Deactivated") {
                setActiveTab("lifecycle");
            } else {
                setActiveTab("attributes");
            }
        },
        [handleRefreshRow, isFips],
    );

    const handleRoundTrip = useCallback(
        (nextVerb: CryptoVerb, handoff: Omit<StudioHandoff, "id">) => {
            if (!selectedRow) return;
            const summary = rowToObjectSummary(selectedRow);
            const counterpartUid = findCounterpartKeyUid(summary, nextVerb);
            if (counterpartUid && counterpartUid !== selectedRow.object_id) {
                setSelectedUid(counterpartUid);
                if (!objects?.some((r) => r.object_id === counterpartUid)) {
                    void handleRefreshRow(counterpartUid);
                }
            }
            setActiveTab("crypto");
            setPanelVerb(nextVerb);
            setPanelHandoff((prev) => ({ ...handoff, id: (prev?.id ?? 0) + 1 }));
        },
        [handleRefreshRow, objects, selectedRow],
    );

    const handleTableQueryChange = useCallback(
        (payload: TableQueryChangePayload) => {
            currentPageRef.current = payload.page;
            pageSizeRef.current = payload.pageSize;
            hasColumnFiltersRef.current = payload.hasColumnFilters;
            hasAttributeSortRef.current = payload.hasAttributeSort;
            uidSortOrderRef.current = payload.uidSortOrder;
            setCurrentPage(payload.page);
            setPageSize(payload.pageSize);
            setHasColumnFilters(payload.hasColumnFilters);
            setActiveColumnFilters(payload.columnFilters);
            setHasAttributeSort(payload.hasAttributeSort);
            setUidSortOrder(payload.uidSortOrder);
            if (payload.hasColumnFilters || payload.hasAttributeSort) {
                const list = objectsRef.current;
                if (list && list.some((r) => r.meta === undefined)) {
                    void enrichRowsWithProgress(list, true);
                    return;
                }
            }
            void enrichVisibleRows(payload.visibleRows);
        },
        [enrichRowsWithProgress, enrichVisibleRows],
    );

    const handleToggleLockColumn = useCallback(
        (key: LocateColumnKey) => {
            const { prefs } = toggleLockedColumn(columnPrefs, key);
            saveLocateColumnPrefs(prefs);
            setColumnPrefs(prefs);
        },
        [columnPrefs],
    );

    const handleReorderColumn = useCallback((sourceKey: LocateColumnKey | null, targetKey: LocateColumnKey) => {
        setColumnPrefs((prev) => {
            const next = reorderUnlockedColumn(prev, sourceKey, targetKey);
            saveLocateColumnPrefs(next);
            return next;
        });
    }, []);

    const handleResetColumns = useCallback(() => {
        setColumnPrefs(resetLocateColumnPrefs());
    }, []);

    const handleInspectUid = useCallback(
        (uid: string) => {
            selectedUidRef.current = uid;
            setSelectedUid(uid);
            setActiveTab("attributes");
            if (!objects?.some((r) => r.object_id === uid)) {
                void handleRefreshRow(uid);
            }
        },
        [handleRefreshRow, objects],
    );

    const handleFeedback = useCallback((msg: string) => {
        setResult({ kind: "error", text: msg });
    }, []);

    const handleCloseDetailPanel = useCallback(() => {
        selectedUidRef.current = null;
        setSelectedUid(null);
    }, []);

    return (
        <div className="p-2 sm:p-6 [&_.ant-card-body]:max-sm:p-3!">
            <h1 className="text-2xl font-bold mb-6">{t("title")}</h1>

            <div className="mb-8 space-y-2">
                <p>{t("intro")}</p>
            </div>

            <Form form={form} onFinish={onFinish} onValuesChange={handleFormValuesChange} layout="vertical">
                <Space direction="vertical" size="middle" style={{ display: "flex" }}>
                    <Card>
                        <h3 className="text-m font-bold mb-4">{t("basicSearchCriteria")}</h3>
                        <Row gutter={[16, 16]}>
                            <Col xs={24} sm={12} md={12} lg={12} xl={6}>
                                <Form.Item name="tags" label={t("common:tags")} help={t("tagsHelp")}>
                                    <Select mode="tags" placeholder={t("common:enterTags")} open={false} suffixIcon={null} />
                                </Form.Item>
                            </Col>
                            <Col xs={24} sm={12} md={12} lg={12} xl={6}>
                                <Form.Item name="cryptographicAlgorithm" label={t("cryptoAlgorithm")} help={t("cryptoAlgorithmHelp")}>
                                    <Select options={[NO_FILTER, ...cryptoAlgorithms]} allowClear placeholder={t("selectAlgorithm")} />
                                </Form.Item>
                            </Col>
                            <Col xs={24} sm={12} md={12} lg={12} xl={6}>
                                <Form.Item name="cryptographicLength" label={t("cryptoLength")} help={t("cryptoLengthHelp")}>
                                    <Input type="number" placeholder={t("enterLengthInBits")} min={0} />
                                </Form.Item>
                            </Col>
                            <Col xs={24} sm={12} md={12} lg={12} xl={6}>
                                <Form.Item name="state" label={t("common:state")} help={t("common:state")}>
                                    <Select allowClear placeholder={t("selectState")} options={[NO_FILTER, ...objectStates]} />
                                </Form.Item>
                            </Col>
                        </Row>
                    </Card>

                    <Card>
                        <h3 className="text-m font-bold mb-4">{t("objectTypeAndFormat")}</h3>
                        <Row gutter={[16, 16]}>
                            <Col xs={24} sm={12} md={12} lg={12} xl={12}>
                                <Form.Item name="objectType" label={t("common:objectType")} help={t("objectTypeHelp")}>
                                    <Select options={[NO_FILTER, ...objectTypes]} allowClear placeholder={t("selectObjectType")} />
                                </Form.Item>
                            </Col>
                            <Col xs={24} sm={12} md={12} lg={12} xl={12}>
                                <Form.Item name="keyFormatType" label={t("keyFormatType")} help={t("keyFormatTypeHelp")}>
                                    <Select options={[NO_FILTER, ...keyFormatTypes]} allowClear placeholder={t("selectKeyFormat")} />
                                </Form.Item>
                            </Col>
                        </Row>
                    </Card>

                    <Card>
                        <h3 className="text-m font-bold mb-4">{t("linkedObjects")}</h3>
                        <Row gutter={[16, 16]}>
                            <Col xs={24} sm={12} md={12} lg={8} xl={8}>
                                <Form.Item name="publicKeyId" label={t("publicKeyId")} help={t("publicKeyIdHelp")}>
                                    <Input placeholder={t("enterPublicKeyId")} />
                                </Form.Item>
                            </Col>
                            <Col xs={24} sm={12} md={12} lg={8} xl={8}>
                                <Form.Item name="privateKeyId" label={t("privateKeyId")} help={t("privateKeyIdHelp")}>
                                    <Input placeholder={t("enterPrivateKeyId")} />
                                </Form.Item>
                            </Col>
                            <Col xs={24} sm={12} md={12} lg={8} xl={8}>
                                <Form.Item name="certificateId" label={t("certificateId")} help={t("certificateIdHelp")}>
                                    <Input placeholder={t("enterCertificateId")} />
                                </Form.Item>
                            </Col>
                        </Row>
                    </Card>

                    <Card>
                        <h3 className="text-m font-bold mb-4">{t("attributeFilters")}</h3>
                        <Row gutter={[16, 16]}>
                            <Col xs={24} md={12}>
                                <Form.Item name="vendorAttributes" label={t("vendorAttributes")} help={t("vendorAttributesHelp")}>
                                    <Select mode="tags" placeholder={t("enterVendorAttributes")} open={false} suffixIcon={null} />
                                </Form.Item>
                            </Col>
                            <Col xs={24} md={12}>
                                <Form.Item name="dateRanges" label={t("dateRanges")} help={t("dateRangesHelp")}>
                                    <Select mode="tags" placeholder={t("enterDateRanges")} open={false} suffixIcon={null} />
                                </Form.Item>
                            </Col>
                        </Row>
                    </Card>

                    <Form.Item>
                        <Button
                            type="primary"
                            htmlType="submit"
                            loading={isLoading}
                            className="w-full text-white font-medium"
                            data-testid="submit-btn"
                        >
                            {t("searchObjects")}
                        </Button>
                    </Form.Item>
                </Space>
            </Form>
            {result && (
                <div ref={responseRef} data-testid="response-output">
                    <Card title={t("responseTitle")}>
                        <div ref={resultsAreaRef} className="space-y-4">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="space-y-0.5">
                                    <div className="font-bold" role="status" data-testid="locate-count-summary">
                                        {result.kind === "located"
                                            ? quickFilter.trim() !== "" || hasColumnFilters
                                                ? t("workspace.filteredObjectsCount", {
                                                      shown: columnFilteredRows.length,
                                                      total: objects?.length ?? result.count,
                                                  })
                                                : t("objectsLocated", { count: result.count })
                                            : result.text}
                                    </div>
                                    {(objects?.length ?? 0) > 0 && (
                                        <div className="text-xs text-gray-500 dark:text-gray-400">{t("workspace.clickRowHint")}</div>
                                    )}
                                </div>

                                {(objects?.length ?? 0) > 0 && (
                                    <div className="flex min-w-0 max-w-full flex-wrap items-center gap-2">
                                        {enrichProgress && (
                                            <Space wrap size={6} data-testid="locate-enrich-progress">
                                                <span className="text-xs text-gray-500 dark:text-gray-400">
                                                    {t("workspace.loadingDetailsProgress", enrichProgress)}
                                                </span>
                                                <Button
                                                    size="small"
                                                    type="link"
                                                    className="p-0 h-auto"
                                                    data-testid="locate-cancel-enrich-btn"
                                                    onClick={() => {
                                                        fullEnrichRunningRef.current = false;
                                                        enrichAbortRef.current?.abort();
                                                        setEnrichProgress(null);
                                                    }}
                                                >
                                                    {t("workspace.cancelLoadingDetails")}
                                                </Button>
                                            </Space>
                                        )}
                                        {!enrichProgress &&
                                            (quickFilter.trim() !== "" || hasColumnFilters || hasAttributeSort) &&
                                            Boolean(objects?.some((r) => r.meta === undefined)) && (
                                                <Space wrap size={6} data-testid="locate-incomplete-filter-warning">
                                                    <span className="text-xs text-amber-600 dark:text-amber-400">
                                                        {t("workspace.incompleteFilterWarning")}
                                                    </span>
                                                    <Button
                                                        size="small"
                                                        type="link"
                                                        className="p-0 h-auto"
                                                        data-testid="locate-resume-enrich-btn"
                                                        onClick={requestFullEnrichIfNeeded}
                                                    >
                                                        {t("workspace.resumeLoadingDetails")}
                                                    </Button>
                                                </Space>
                                            )}
                                        <Input.Search
                                            allowClear
                                            size="small"
                                            className="w-full sm:w-64 max-w-full"
                                            aria-label={t("workspace.quickFilterPlaceholder")}
                                            value={quickFilter}
                                            onChange={(e) => {
                                                const val = e.target.value;
                                                setQuickFilter(val);
                                                setCurrentPage(1);
                                                if (val.trim()) {
                                                    requestFullEnrichIfNeeded();
                                                }
                                            }}
                                            placeholder={t("workspace.quickFilterPlaceholder")}
                                            data-testid="locate-quick-filter"
                                        />
                                        <Button
                                            size="small"
                                            type={customizingColumns ? "primary" : "default"}
                                            icon={<SettingOutlined />}
                                            onClick={() => setCustomizingColumns((v) => !v)}
                                            data-testid="locate-customize-columns-btn"
                                        >
                                            {customizingColumns ? t("workspace.doneCustomizingColumns") : t("workspace.customizeColumns")}
                                        </Button>
                                        {!isDefaultLocateColumnPrefs(columnPrefs) && (
                                            <Button
                                                size="small"
                                                icon={<ReloadOutlined />}
                                                onClick={handleResetColumns}
                                                data-testid="locate-reset-columns-btn"
                                            >
                                                {t("workspace.resetColumns")}
                                            </Button>
                                        )}
                                    </div>
                                )}
                            </div>

                            {customizingColumns && (
                                <Alert
                                    type="info"
                                    showIcon
                                    message={
                                        columnPrefs.locked.length >= MAX_LOCKED_COLUMNS
                                            ? `${t("workspace.customizeHint", { max: MAX_LOCKED_COLUMNS })} ${t("workspace.maxLockedReached", { max: MAX_LOCKED_COLUMNS })}`
                                            : t("workspace.customizeHint", { max: MAX_LOCKED_COLUMNS })
                                    }
                                    data-testid="locate-customize-hint"
                                />
                            )}

                            {canLoadMore && (
                                <Space data-testid="locate-more-may-match">
                                    <Typography.Text type="warning">
                                        {t("moreObjectsMayMatch", { count: objects?.length ?? 0 })}
                                    </Typography.Text>
                                    <Button data-testid="locate-load-more" loading={isLoadingMore} onClick={() => void loadMore()}>
                                        {t("loadMore")}
                                    </Button>
                                </Space>
                            )}

                            <div data-testid={canFitSplit && selectedRow ? "locate-splitter" : undefined}>
                                <Splitter>
                                    <Splitter.Panel min={360}>
                                        <div className={canFitSplit && selectedRow ? "pr-3" : ""}>
                                            <LocateResultsTable
                                                rows={filteredRows}
                                                selectedUid={selectedUid}
                                                columnPrefs={columnPrefs}
                                                customizingColumns={customizingColumns}
                                                isFips={isFips}
                                                splitPanelOpen={Boolean(canFitSplit && selectedRow)}
                                                availableTableWidth={
                                                    canFitSplit && selectedRow
                                                        ? Math.round(effectiveResultsWidth * 0.58)
                                                        : Math.round(effectiveResultsWidth)
                                                }
                                                objectTypeOptions={objectTypes}
                                                keyFormatOptions={keyFormatTypes}
                                                currentPage={currentPage}
                                                pageSize={pageSize}
                                                onTableQueryChange={handleTableQueryChange}
                                                onRequestFullEnrich={requestFullEnrichIfNeeded}
                                                onSelectRow={handleSelectRow}
                                                onToggleLockColumn={handleToggleLockColumn}
                                                onReorderColumn={handleReorderColumn}
                                                lifecycle={lifecycleHandlers}
                                                onFeedback={handleFeedback}
                                            />
                                        </div>
                                    </Splitter.Panel>
                                    {canFitSplit && selectedRow && (
                                        <Splitter.Panel defaultSize="42%" min={320} max={520} className="kms-locate-detail-side">
                                            <div className="kms-locate-detail-sticky">
                                                <LocateDetailPanel
                                                    key={selectedRow.object_id}
                                                    row={selectedRow}
                                                    activeTab={activeTab}
                                                    onTabChange={setActiveTab}
                                                    onClose={handleCloseDetailPanel}
                                                    serverUrl={serverUrl}
                                                    isFips={isFips}
                                                    panelVerb={panelVerb}
                                                    onVerbChange={setPanelVerb}
                                                    panelHandoff={panelHandoff}
                                                    onRoundTrip={handleRoundTrip}
                                                    onInspectUid={handleInspectUid}
                                                    lifecycle={lifecycleHandlers}
                                                    refreshVersion={refreshVersion}
                                                    rekeyNewUid={rekeyNewUidBySource[selectedRow.object_id] ?? null}
                                                />
                                            </div>
                                        </Splitter.Panel>
                                    )}
                                </Splitter>

                                {!canFitSplit && (
                                    <Drawer
                                        open={selectedRow !== null}
                                        onClose={handleCloseDetailPanel}
                                        closable={false}
                                        width="min(490px, 100vw)"
                                    >
                                        {selectedRow && (
                                            <LocateDetailPanel
                                                key={selectedRow.object_id}
                                                row={selectedRow}
                                                activeTab={activeTab}
                                                onTabChange={setActiveTab}
                                                onClose={handleCloseDetailPanel}
                                                serverUrl={serverUrl}
                                                isFips={isFips}
                                                panelVerb={panelVerb}
                                                onVerbChange={setPanelVerb}
                                                panelHandoff={panelHandoff}
                                                onRoundTrip={handleRoundTrip}
                                                onInspectUid={handleInspectUid}
                                                lifecycle={lifecycleHandlers}
                                                refreshVersion={refreshVersion}
                                                rekeyNewUid={rekeyNewUidBySource[selectedRow.object_id] ?? null}
                                            />
                                        )}
                                    </Drawer>
                                )}
                            </div>
                            <LocateLifecycleDialog
                                dialog={pendingDialog}
                                onClose={() => setPendingDialog(null)}
                                onConfirmRekey={handleConfirmRekey}
                                onConfirmRevoke={handleConfirmRevoke}
                                onConfirmDestroy={handleConfirmDestroy}
                                onRekeyCompleted={(sourceUid, newUid) => {
                                    if (newUid) {
                                        setRekeyNewUidBySource((prev) => ({ ...prev, [sourceUid]: newUid }));
                                    }
                                }}
                                onFeedback={(msg) => setResult({ kind: "error", text: msg })}
                            />
                        </div>
                    </Card>
                </div>
            )}
        </div>
    );
};

export default LocateForm;
