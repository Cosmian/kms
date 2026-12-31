import { HolderOutlined, LockFilled, UnlockOutlined } from "@ant-design/icons";
import { Button, Dropdown, Space, Table, Tag, message } from "antd";
import type { MenuProps, TableColumnsType, TablePaginationConfig } from "antd";
import React, { useCallback, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { getKeyCapabilities } from "../../utils/keyCapabilities";
import { MAX_LOCKED_COLUMNS, type LocateColumnKey, type LocateColumnPrefs } from "../../utils/locateColumns";
import type { LocateLifecycleHandlers } from "./LocateDetailPanel";
import {
    canDestroyRow,
    formatLocateUnixDate,
    isObjectDisabled,
    isPreActiveState,
    matchesColumnFilterValue,
    resolveDisableToggleAction,
    revokeModeForRow,
    rowToObjectSummary,
    stateI18nKey,
    stateTagColor,
    type ActiveColumnFilters,
    type LocateObjectRow,
    type LocatePanelTab,
} from "./locateTypes";

interface DraggableHeaderCellProps extends React.ThHTMLAttributes<HTMLTableCellElement> {
    columnKey?: LocateColumnKey;
    customizing?: boolean;
    locked?: boolean;
    onDragStartCol?: (key: LocateColumnKey) => void;
    onDropCol?: (targetKey: LocateColumnKey) => void;
}

const DraggableHeaderCell: React.FC<DraggableHeaderCellProps> = ({
    columnKey,
    customizing,
    locked,
    onDragStartCol,
    onDropCol,
    children,
    onClick,
    onKeyDown,
    className,
    ...rest
}) => {
    const canDrag = Boolean(customizing && columnKey && !locked);
    return (
        <th
            {...rest}
            className={`${className ?? ""} ${canDrag ? "cursor-grab select-none" : ""}`.trim()}
            draggable={canDrag}
            onClick={(e) => {
                if (customizing) {
                    e.stopPropagation();
                    return;
                }
                onClick?.(e);
            }}
            onKeyDown={(e) => {
                if (customizing && !(e.target instanceof HTMLButtonElement) && (e.key === "Enter" || e.key === " ")) {
                    e.preventDefault();
                    e.stopPropagation();
                    return;
                }
                onKeyDown?.(e);
            }}
            onDragStart={(e) => {
                if (!canDrag || !columnKey) {
                    e.preventDefault();
                    return;
                }
                e.dataTransfer.effectAllowed = "move";
                e.dataTransfer.setData("text/plain", columnKey);
                onDragStartCol?.(columnKey);
            }}
            onDragOver={(e) => {
                if (canDrag) {
                    e.preventDefault();
                    e.dataTransfer.dropEffect = "move";
                }
            }}
            onDrop={(e) => {
                if (!canDrag || !columnKey) return;
                e.preventDefault();
                onDropCol?.(columnKey);
            }}
        >
            {children}
        </th>
    );
};

// Perf Guard #1: module-hoisted table components reference so rows never unmount/remount across renders.
const TABLE_COMPONENTS = {
    header: {
        cell: DraggableHeaderCell,
    },
};

const COLUMN_WIDTHS: Record<LocateColumnKey, number> = {
    object_id: 260,
    object_type: 135,
    cryptographic_algorithm: 135,
    cryptographic_length: 110,
    key_format_type: 135,
    state: 140,
    date: 185,
};

const COMPACT_UID_WIDTH = 145;

export type UidSortOrder = "ascend" | "descend" | null;

export interface TableQueryChangePayload {
    page: number;
    pageSize: number;
    hasColumnFilters: boolean;
    columnFilters: ActiveColumnFilters;
    hasAttributeSort: boolean;
    uidSortOrder: UidSortOrder;
    visibleRows: LocateObjectRow[];
}

interface LocateResultsTableProps {
    rows: LocateObjectRow[];
    selectedUid: string | null;
    columnPrefs: LocateColumnPrefs;
    customizingColumns: boolean;
    isFips: boolean;
    splitPanelOpen: boolean;
    availableTableWidth: number;
    objectTypeOptions: { value: string; label: string }[];
    keyFormatOptions: { value: string; label: string }[];
    currentPage: number;
    pageSize: number;
    onTableQueryChange: (payload: TableQueryChangePayload) => void;
    onRequestFullEnrich: () => void;
    onSelectRow: (row: LocateObjectRow, tab?: LocatePanelTab) => void;
    onToggleLockColumn: (key: LocateColumnKey) => void;
    onReorderColumn: (sourceKey: LocateColumnKey | null, targetKey: LocateColumnKey) => void;
    lifecycle: LocateLifecycleHandlers;
    onFeedback: (msg: string) => void;
}

const LocateResultsTableInner: React.FC<LocateResultsTableProps> = ({
    rows,
    selectedUid,
    columnPrefs,
    customizingColumns,
    isFips,
    splitPanelOpen,
    availableTableWidth,
    objectTypeOptions,
    keyFormatOptions,
    currentPage,
    pageSize,
    onTableQueryChange,
    onRequestFullEnrich,
    onSelectRow,
    onToggleLockColumn,
    onReorderColumn,
    lifecycle,
    onFeedback,
}) => {
    const { t } = useTranslation(["locate", "common"]);
    const [messageApi, messageContextHolder] = message.useMessage();
    const dragSourceRef = useRef<LocateColumnKey | null>(null);
    const contextAnchorRef = useRef<HTMLDivElement | null>(null);
    const contextTriggerElRef = useRef<HTMLElement | null>(null);
    const menuActionSelectedRef = useRef(false);
    const [contextRow, setContextRow] = useState<LocateObjectRow | null>(null);
    const [contextOpen, setContextOpen] = useState(false);

    const openContextMenuAt = useCallback(
        (x: number, y: number, record: LocateObjectRow, focusFirstItem = false, triggerEl?: HTMLElement | null) => {
            contextTriggerElRef.current = triggerEl ?? null;
            menuActionSelectedRef.current = false;
            if (contextAnchorRef.current) {
                contextAnchorRef.current.style.setProperty("left", `${x}px`);
                contextAnchorRef.current.style.setProperty("top", `${y}px`);
            }
            setContextRow(record);
            setContextOpen(true);
            if (focusFirstItem) {
                setTimeout(() => {
                    const first = document.querySelector<HTMLElement>(
                        ".ant-dropdown:not(.ant-dropdown-hidden) .ant-dropdown-menu-item:not(.ant-dropdown-menu-item-disabled)",
                    );
                    first?.focus();
                }, 0);
            }
        },
        [],
    );

    const compactUid = splitPanelOpen || (availableTableWidth > 0 && availableTableWidth < 420);

    const pickBestDate = useCallback(
        (m?: Record<string, unknown>): { ts?: number; label?: string; rotated?: boolean } => {
            if (!m) return {};
            const rotateDate = m["rotate_date"] as number | undefined;
            const initialDate = m["initial_date"] as number | undefined;
            const activationDate = m["activation_date"] as number | undefined;
            const originalCreationDate = m["original_creation_date"] as number | undefined;
            if (typeof rotateDate === "number") return { ts: rotateDate, label: t("lastRotation"), rotated: true };
            if (typeof initialDate === "number") return { ts: initialDate, label: t("created") };
            if (typeof activationDate === "number") return { ts: activationDate, label: t("activated") };
            if (typeof originalCreationDate === "number") return { ts: originalCreationDate, label: t("created") };
            return {};
        },
        [t],
    );

    const renderHeaderTitle = useCallback(
        (key: LocateColumnKey, label: string) => {
            const isLocked = columnPrefs.locked.includes(key);
            const isUid = key === "object_id";
            const maxReached = !isLocked && columnPrefs.locked.length >= MAX_LOCKED_COLUMNS;
            if (!customizingColumns) {
                return (
                    <span className="inline-flex items-center gap-1">
                        {isLocked && !isUid && <LockFilled className="text-xs text-orange-600 dark:text-orange-400" />}
                        <span>{label}</span>
                    </span>
                );
            }
            const lockTitle = isUid
                ? t("workspace.uidAlwaysLocked")
                : isLocked
                  ? t("workspace.unlockColumn")
                  : maxReached
                    ? t("workspace.maxLockedReached", { max: MAX_LOCKED_COLUMNS })
                    : t("workspace.lockColumn");
            return (
                <span className="inline-flex items-center gap-1.5">
                    {!isLocked && <HolderOutlined className="text-gray-400" />}
                    <span>{label}</span>
                    <Button
                        type="text"
                        size="small"
                        disabled={isUid || maxReached}
                        title={lockTitle}
                        aria-label={lockTitle}
                        data-testid={`col-lock-${key}`}
                        icon={isLocked ? <LockFilled /> : <UnlockOutlined />}
                        onClick={(e) => {
                            e.stopPropagation();
                            onToggleLockColumn(key);
                        }}
                    />
                </span>
            );
        },
        [columnPrefs.locked, customizingColumns, onToggleLockColumn, t],
    );

    const baseColumnDefs = useMemo((): Record<LocateColumnKey, TableColumnsType<LocateObjectRow>[number]> => {
        const naLabel = t("common:na");
        const loadingCell = (
            <span className="text-gray-400" data-testid="locate-cell-loading">
                …
            </span>
        );
        const typeFilterItems =
            objectTypeOptions.length > 0
                ? [...objectTypeOptions.map((o) => ({ text: o.label, value: o.value })), { text: naLabel, value: naLabel }]
                : Array.from(new Set(rows.map((o) => o.attributes?.ObjectType || naLabel))).map((v) => ({ text: v, value: v }));
        const distinctAlgos = Array.from(
            new Set(rows.map((o) => o.meta?.cryptographic_algorithm as string | undefined).filter((v): v is string => Boolean(v))),
        );
        const formatFilterItems =
            keyFormatOptions.length > 0
                ? [...keyFormatOptions.map((o) => ({ text: o.label, value: o.value })), { text: naLabel, value: naLabel }]
                : Array.from(
                      new Set(rows.map((o) => o.attributes?.KeyFormatType ?? (o.meta?.key_format_type as string | undefined) ?? naLabel)),
                  ).map((v) => ({ text: v, value: v }));
        const distinctStates = Array.from(new Set(rows.map((o) => o.state ?? "Unknown")));
        const filterDropdownHandler = {
            onOpenChange: (open: boolean) => {
                if (open) onRequestFullEnrich();
            },
        };

        return {
            object_id: {
                title: renderHeaderTitle("object_id", "UID"),
                dataIndex: "object_id",
                key: "object_id",
                sorter: customizingColumns ? false : (a, b) => a.object_id.localeCompare(b.object_id),
                render: (v: string, r) => (
                    <button
                        type="button"
                        data-testid="locate-uid-btn"
                        title={v}
                        className={`font-mono text-xs text-left bg-transparent border-0 p-0 text-inherit hover:underline cursor-pointer ${
                            r.object_id === selectedUid ? "font-semibold" : ""
                        } ${compactUid ? "truncate max-w-[125px] inline-block align-bottom" : "break-all"}`.trim()}
                        onClick={(e) => {
                            e.stopPropagation();
                            onSelectRow(r);
                        }}
                        onKeyDown={(e) => {
                            if (e.key === "ContextMenu" || (e.shiftKey && e.key === "F10")) {
                                e.preventDefault();
                                e.stopPropagation();
                                const rect = e.currentTarget.getBoundingClientRect();
                                openContextMenuAt(rect.left + 12, rect.bottom + 4, r, true, e.currentTarget);
                            }
                        }}
                    >
                        {v}
                    </button>
                ),
            },
            object_type: {
                title: renderHeaderTitle("object_type", t("colType")),
                key: "object_type",
                filters: customizingColumns ? undefined : typeFilterItems,
                filterDropdownProps: filterDropdownHandler,
                onFilter: (val, rec) => matchesColumnFilterValue("object_type", val as string, rec, naLabel),
                sorter: customizingColumns
                    ? false
                    : (a, b) => (a.attributes?.ObjectType ?? "").localeCompare(b.attributes?.ObjectType ?? ""),
                render: (_, r) => r.attributes?.ObjectType || (r.meta === undefined ? loadingCell : naLabel),
            },
            cryptographic_algorithm: {
                title: renderHeaderTitle("cryptographic_algorithm", t("colAlgorithm")),
                key: "cryptographic_algorithm",
                filters: customizingColumns ? undefined : distinctAlgos.map((v) => ({ text: v, value: v })),
                filterDropdownProps: filterDropdownHandler,
                onFilter: (val, rec) => matchesColumnFilterValue("cryptographic_algorithm", val as string, rec, naLabel),
                sorter: customizingColumns
                    ? false
                    : (a, b) =>
                          ((a.meta?.cryptographic_algorithm as string | undefined) ?? "").localeCompare(
                              (b.meta?.cryptographic_algorithm as string | undefined) ?? "",
                          ),
                render: (_, r) => (r.meta?.cryptographic_algorithm as string | undefined) || (r.meta === undefined ? loadingCell : naLabel),
            },
            cryptographic_length: {
                title: renderHeaderTitle("cryptographic_length", t("colLength")),
                key: "cryptographic_length",
                sorter: customizingColumns
                    ? false
                    : (a, b) =>
                          ((a.meta?.cryptographic_length as number | undefined) ?? -1) -
                          ((b.meta?.cryptographic_length as number | undefined) ?? -1),
                render: (_, r) => {
                    const len = r.meta?.cryptographic_length as number | undefined;
                    if (len != null) return t("bits", { len });
                    return r.meta === undefined ? loadingCell : naLabel;
                },
            },
            key_format_type: {
                title: renderHeaderTitle("key_format_type", t("colFormat")),
                key: "key_format_type",
                filters: customizingColumns ? undefined : formatFilterItems,
                filterDropdownProps: filterDropdownHandler,
                onFilter: (val, rec) => matchesColumnFilterValue("key_format_type", val as string, rec, naLabel),
                sorter: customizingColumns
                    ? false
                    : (a, b) =>
                          (a.attributes?.KeyFormatType ?? (a.meta?.key_format_type as string | undefined) ?? "").localeCompare(
                              b.attributes?.KeyFormatType ?? (b.meta?.key_format_type as string | undefined) ?? "",
                          ),
                render: (_, r) =>
                    r.attributes?.KeyFormatType ??
                    (r.meta?.key_format_type as string | undefined) ??
                    (r.meta === undefined ? loadingCell : naLabel),
            },
            state: {
                title: renderHeaderTitle("state", t("common:state")),
                dataIndex: "state",
                key: "state",
                filters: customizingColumns ? undefined : distinctStates.map((s) => ({ text: t(stateI18nKey(s)), value: s })),
                onFilter: (val, rec) => matchesColumnFilterValue("state", val as string, rec, naLabel),
                sorter: customizingColumns ? false : (a, b) => (a.state ?? "").localeCompare(b.state ?? ""),
                render: (s: string | undefined, r) => (
                    <Space size={[4, 4]} wrap>
                        <Tag color={stateTagColor(s)}>{t(stateI18nKey(s))}</Tag>
                        {isObjectDisabled(r.meta) && (
                            <Tag color="volcano" data-testid="locate-disabled-tag">
                                {t("storage.disabled")}
                            </Tag>
                        )}
                        {r.meta?.archive_date != null && (
                            <Tag color="purple" data-testid="locate-archived-tag">
                                {t("storage.archived")}
                            </Tag>
                        )}
                    </Space>
                ),
            },
            date: {
                title: renderHeaderTitle("date", t("colDate")),
                key: "date",
                sorter: customizingColumns ? false : (a, b) => (pickBestDate(a.meta).ts ?? 0) - (pickBestDate(b.meta).ts ?? 0),
                render: (_, r) => {
                    const { ts, label, rotated } = pickBestDate(r.meta);
                    if (!ts) {
                        if (/^hsm[0-9]*::/.test(r.object_id)) {
                            return (
                                <span className="text-xs text-gray-400" title={t("hsmNoDate")}>
                                    HSM
                                </span>
                            );
                        }
                        return <span className="text-gray-400">—</span>;
                    }
                    const formatted = formatLocateUnixDate(ts);
                    return (
                        <span className="text-xs whitespace-nowrap" title={label ? `${label}: ${formatted}` : formatted}>
                            {rotated ? <span className="text-blue-600 dark:text-blue-400">↻ </span> : null}
                            {formatted}
                        </span>
                    );
                },
            },
        };
    }, [
        customizingColumns,
        keyFormatOptions,
        objectTypeOptions,
        onRequestFullEnrich,
        openContextMenuAt,
        onSelectRow,
        pickBestDate,
        renderHeaderTitle,
        rows,
        selectedUid,
        compactUid,
        t,
    ]);

    const columns: TableColumnsType<LocateObjectRow> = useMemo(() => {
        const displayOrder: LocateColumnKey[] = splitPanelOpen
            ? ["object_id", "state", ...columnPrefs.order.filter((k) => k !== "object_id" && k !== "state")]
            : columnPrefs.order;
        const widthOf = (colKey: LocateColumnKey) => (colKey === "object_id" && compactUid ? COMPACT_UID_WIDTH : COLUMN_WIDTHS[colKey]);
        const narrowTable = availableTableWidth > 0 && availableTableWidth < 420;
        const hasExtraLocked = !narrowTable && columnPrefs.locked.length > 1;
        const lockedWidthSum = columnPrefs.locked.reduce((acc, k) => acc + widthOf(k), 0);
        const releaseExtraPins = splitPanelOpen && availableTableWidth > 0 && lockedWidthSum > availableTableWidth * 0.5;

        return displayOrder.map((colKey) => {
            const base = baseColumnDefs[colKey];
            const isLocked = columnPrefs.locked.includes(colKey);
            const shouldPinLeft = hasExtraLocked && isLocked && (!releaseExtraPins || colKey === "object_id");
            return {
                ...base,
                width: widthOf(colKey),
                fixed: shouldPinLeft ? "left" : undefined,
                onHeaderCell: () =>
                    ({
                        columnKey: colKey,
                        customizing: customizingColumns,
                        locked: isLocked,
                        onDragStartCol: (k: LocateColumnKey) => {
                            dragSourceRef.current = k;
                        },
                        onDropCol: (targetKey: LocateColumnKey) => {
                            onReorderColumn(dragSourceRef.current, targetKey);
                            dragSourceRef.current = null;
                        },
                    }) as React.ThHTMLAttributes<HTMLTableCellElement>,
            };
        });
    }, [
        availableTableWidth,
        baseColumnDefs,
        columnPrefs.locked,
        columnPrefs.order,
        compactUid,
        customizingColumns,
        onReorderColumn,
        splitPanelOpen,
    ]);

    // Perf Guard #2: single page-level controlled Dropdown menu computed only for the right-clicked row.
    const contextMenuItems: MenuProps["items"] = useMemo(() => {
        if (!contextRow) return [];
        const caps = getKeyCapabilities(rowToObjectSummary(contextRow), isFips);
        const isArchived = contextRow.meta?.archive_date != null;
        const disableAction = resolveDisableToggleAction(contextRow);
        const revokeMode = revokeModeForRow(contextRow);
        const destroyAllowed = canDestroyRow(contextRow);
        const items: MenuProps["items"] = [];

        if (!caps.disabledReason && caps.verbs.length > 0) {
            items.push({
                key: "crypto",
                label: <span data-testid="locate-ctx-crypto">{t("workspace.context.useInCrypto")}</span>,
                onClick: () => {
                    menuActionSelectedRef.current = true;
                    setContextOpen(false);
                    onSelectRow(contextRow, "crypto");
                },
            });
        }
        items.push(
            {
                key: "attributes",
                label: <span data-testid="locate-ctx-attributes">{t("workspace.context.viewAttributes")}</span>,
                onClick: () => {
                    menuActionSelectedRef.current = true;
                    setContextOpen(false);
                    onSelectRow(contextRow, "attributes");
                },
            },
            {
                key: "rotation",
                label: <span data-testid="locate-ctx-rotation">{t("workspace.context.rotation")}</span>,
                onClick: () => {
                    menuActionSelectedRef.current = true;
                    setContextOpen(false);
                    onSelectRow(contextRow, "rotation");
                },
            },
            {
                key: "access",
                label: <span data-testid="locate-ctx-access">{t("workspace.context.access")}</span>,
                onClick: () => {
                    menuActionSelectedRef.current = true;
                    setContextOpen(false);
                    onSelectRow(contextRow, "access");
                },
            },
            {
                key: "lifecycle",
                label: <span data-testid="locate-ctx-lifecycle">{t("workspace.context.lifecycle")}</span>,
                onClick: () => {
                    menuActionSelectedRef.current = true;
                    setContextOpen(false);
                    onSelectRow(contextRow, "lifecycle");
                },
            },
            { type: "divider" },
            {
                key: "copy-uid",
                label: <span data-testid="locate-ctx-copy-uid">{t("workspace.copyUid")}</span>,
                onClick: () => {
                    setContextOpen(false);
                    void navigator.clipboard.writeText(contextRow.object_id);
                    void messageApi.success(t("workspace.copiedUid"));
                },
            },
        );

        if (isPreActiveState(contextRow.state)) {
            items.push({
                key: "activate",
                label: <span data-testid="locate-ctx-activate">{t("workspace.lifecycle.activate")}</span>,
                onClick: () => {
                    setContextOpen(false);
                    void lifecycle.onActivate(contextRow.object_id).catch((e: unknown) => {
                        onFeedback(e instanceof Error ? e.message : String(e));
                    });
                },
            });
        }
        if (disableAction) {
            items.push({
                key: "disable-enable",
                label: disableAction === "disable" ? t("workspace.lifecycle.disable") : t("workspace.lifecycle.enable"),
                onClick: () => {
                    setContextOpen(false);
                    void lifecycle.onToggleDisable(contextRow).catch((e: unknown) => {
                        onFeedback(e instanceof Error ? e.message : String(e));
                    });
                },
            });
        }
        items.push(
            {
                key: "archive-recover",
                label: (
                    <span data-testid={isArchived ? "locate-ctx-recover" : "locate-ctx-archive"}>
                        {isArchived ? t("workspace.lifecycle.recover") : t("workspace.lifecycle.archive")}
                    </span>
                ),
                onClick: () => {
                    setContextOpen(false);
                    void lifecycle.onToggleArchive(contextRow).catch((e: unknown) => {
                        onFeedback(e instanceof Error ? e.message : String(e));
                    });
                },
            },
            { type: "divider" },
        );

        if (revokeMode !== null) {
            items.push({
                key: "revoke",
                label: <span data-testid="locate-ctx-revoke">{t("workspace.lifecycle.revoke")}</span>,
                onClick: () => {
                    menuActionSelectedRef.current = true;
                    setContextOpen(false);
                    lifecycle.onOpenDialog("revoke", contextRow, contextTriggerElRef.current);
                },
            });
        }
        items.push({
            key: "destroy",
            danger: true,
            disabled: !destroyAllowed,
            label: (
                <span data-testid="locate-ctx-destroy" title={!destroyAllowed ? t("workspace.lifecycle.revokeFirst") : undefined}>
                    {destroyAllowed
                        ? t("workspace.lifecycle.destroy")
                        : `${t("workspace.lifecycle.destroy")} (${t("workspace.lifecycle.revokeFirst")})`}
                </span>
            ),
            onClick: () => {
                menuActionSelectedRef.current = true;
                setContextOpen(false);
                if (destroyAllowed) {
                    lifecycle.onOpenDialog("destroy", contextRow, contextTriggerElRef.current);
                }
            },
        });

        return items;
    }, [contextRow, isFips, lifecycle, messageApi, onFeedback, onSelectRow, t]);

    const paginationConfig: TablePaginationConfig = useMemo(
        () => ({
            current: currentPage,
            pageSize,
            showSizeChanger: true,
            responsive: true,
            pageSizeOptions: [50, 100, 500, 1000],
        }),
        [currentPage, pageSize],
    );

    return (
        <>
            {messageContextHolder}
            <Dropdown
                menu={{ items: contextMenuItems }}
                open={contextOpen}
                onOpenChange={(open) => {
                    setContextOpen(open);
                    if (!open && !menuActionSelectedRef.current && contextTriggerElRef.current) {
                        const target = contextTriggerElRef.current;
                        setTimeout(() => {
                            if (target.isConnected) {
                                target.focus();
                            }
                        }, 30);
                    }
                }}
                trigger={["click"]}
            >
                <div ref={contextAnchorRef} className="kms-locate-context-anchor" aria-hidden="true" />
            </Dropdown>

            <div className="[&_.ant-pagination]:flex-wrap [&_.ant-pagination]:gap-y-1">
                <Table<LocateObjectRow>
                    size="small"
                    components={TABLE_COMPONENTS}
                    columns={columns}
                    dataSource={rows}
                    rowKey="object_id"
                    scroll={{ x: "max-content" }}
                    pagination={paginationConfig}
                    onChange={(pagination, filters, sorter, extra) => {
                        const nextPage = pagination.current || 1;
                        const nextSize = pagination.pageSize || pageSize;
                        const hasColumnFilters = Object.values(filters).some((v) => Array.isArray(v) && v.length > 0);
                        const sortArr = Array.isArray(sorter) ? sorter : [sorter];
                        const hasAttributeSort = sortArr.some((s) => Boolean(s?.order && s?.columnKey && s.columnKey !== "object_id"));
                        const uidSorter = sortArr.find((s) => (s?.columnKey ?? s?.field) === "object_id");
                        const uidSortOrder: UidSortOrder =
                            uidSorter?.order === "ascend" || uidSorter?.order === "descend" ? uidSorter.order : null;
                        const start = (nextPage - 1) * nextSize;
                        onTableQueryChange({
                            page: nextPage,
                            pageSize: nextSize,
                            hasColumnFilters,
                            columnFilters: filters as ActiveColumnFilters,
                            hasAttributeSort,
                            uidSortOrder,
                            visibleRows: extra.currentDataSource.slice(start, start + nextSize),
                        });
                    }}
                    rowClassName={(record) => `cursor-pointer ${record.object_id === selectedUid ? "kms-locate-selected-row" : ""}`.trim()}
                    onRow={(record) => ({
                        "aria-selected": record.object_id === selectedUid,
                        onClick: () => onSelectRow(record),
                        onContextMenu: (e) => {
                            e.preventDefault();
                            const uidBtn = (e.currentTarget as HTMLElement).querySelector<HTMLElement>('[data-testid="locate-uid-btn"]');
                            openContextMenuAt(e.clientX, e.clientY, record, false, uidBtn);
                        },
                    })}
                />
            </div>
        </>
    );
};

export const LocateResultsTable = React.memo(LocateResultsTableInner);
