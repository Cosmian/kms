import { SearchOutlined } from "@ant-design/icons";
import { Input, Modal, type InputRef } from "antd";
import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router-dom";
import { useBranding } from "../../contexts/useBranding";
import { MenuItem, getMenuItems, isCreateOrImportItem } from "../../menuItems";
import type { UiFeatures } from "../../utils/uiConfig";
import {
    QUICK_JUMP_MAX_RESULTS,
    buildQuickJumpEntries,
    isApplePlatform,
    isQuickJumpHotkey,
    matchRanges,
    queryTokens,
    searchQuickJump,
    type MatchRange,
} from "../../utils/quickJump";

type QuickJumpProps = {
    isFips: boolean;
    features?: UiFeatures | null;
    hasCreateAccess: boolean;
};

type PanelProps = QuickJumpProps & {
    inputRef: React.RefObject<InputRef | null>;
    onClose: () => void;
};

const KBD_CLASS =
    "inline-flex min-w-5 items-center justify-center rounded border border-slate-300 bg-white px-1 font-mono text-[11px] font-semibold leading-5 text-slate-600 dark:border-slate-600 dark:bg-[#1c2030] dark:text-slate-300";

/** `text` with its matched parts in bold blue, the VS Code Quick Open convention (bold is the non-color cue). */
const Highlighted: React.FC<{ text: string; ranges: readonly MatchRange[] }> = ({ text, ranges }) => {
    const parts: React.ReactNode[] = [];
    let at = 0;
    for (const [start, end] of ranges) {
        parts.push(
            text.slice(at, start),
            <mark key={start} className="bg-transparent font-bold text-blue-700 dark:text-blue-300" data-testid="quick-jump-match">
                {text.slice(start, end)}
            </mark>,
        );
        at = end;
    }
    parts.push(text.slice(at));
    return <>{parts}</>;
};

/** Search field and result list. Mounted only while the dialog is open so every opening starts clean. */
const QuickJumpPanel: React.FC<PanelProps> = ({ isFips, features, hasCreateAccess, inputRef, onClose }) => {
    const { t } = useTranslation("layout");
    const { t: tMenu } = useTranslation("menu");
    const branding = useBranding();
    const navigate = useNavigate();
    const listId = useId();
    const [query, setQuery] = useState("");
    const [selectedIndex, setSelectedIndex] = useState(0);
    // Only keyboard moves scroll the list: scrolling on hover would make rows slide under the pointer.
    const scrollToActive = useRef(false);

    // antd shows the dialog a frame or two after mounting it and focuses it only after its 0.3 s
    // zoom: take the focus as soon as possible so keys typed right after Ctrl+K count.
    useEffect(() => {
        let tries = 0;
        let frame = requestAnimationFrame(function focusInput() {
            inputRef.current?.focus();
            if (document.activeElement !== inputRef.current?.input && ++tries < 30) frame = requestAnimationFrame(focusInput);
        });
        return () => cancelAnimationFrame(frame);
    }, [inputRef]);

    const entries = useMemo(() => {
        const items = getMenuItems({ enableCovercrypt: branding.enableCovercrypt, pqcLabel: branding.pqcLabel, isFips, features });
        // Same labels as the Sidebar: translated by route key, branding labels verbatim.
        const displayLabel = (item: MenuItem) => (item.rawLabel ? item.label : tMenu(item.key, { defaultValue: item.label }));
        return buildQuickJumpEntries(items, displayLabel, (item) => hasCreateAccess || !isCreateOrImportItem(item));
    }, [branding.enableCovercrypt, branding.pqcLabel, features, hasCreateAccess, isFips, tMenu]);

    const { entries: results, total } = useMemo(() => searchQuickJump(entries, query), [entries, query]);
    const tokens = useMemo(() => queryTokens(query), [query]);
    // The entry list can shrink while the dialog is open (late features or create-right answers).
    const activeIndex = Math.min(selectedIndex, Math.max(results.length - 1, 0));
    const optionId = (index: number) => `${listId}-option-${index}`;
    const activeId = results.length > 0 ? optionId(activeIndex) : undefined;

    useEffect(() => {
        if (activeId && scrollToActive.current) document.getElementById(activeId)?.scrollIntoView({ block: "nearest" });
        scrollToActive.current = false;
    }, [activeId]);

    const jumpTo = (index: number) => {
        const entry = results[index];
        if (!entry) return;
        onClose();
        void navigate(`/${entry.key}`);
    };

    const onKeyDown = (event: React.KeyboardEvent<HTMLInputElement>) => {
        // Enter or arrows pressed while composing (CJK input methods) belong to the input method;
        // keyCode 229 covers Safari, which reports isComposing=false on the confirming Enter.
        if (event.nativeEvent.isComposing || event.keyCode === 229) return;
        if (event.key === "ArrowDown" && results.length > 0) {
            event.preventDefault();
            scrollToActive.current = true;
            setSelectedIndex((activeIndex + 1) % results.length);
        } else if (event.key === "ArrowUp" && results.length > 0) {
            event.preventDefault();
            scrollToActive.current = true;
            setSelectedIndex((activeIndex - 1 + results.length) % results.length);
        } else if (event.key === "Enter") {
            event.preventDefault();
            jumpTo(activeIndex);
        }
    };

    const status = results.length === 0 ? t("quickJump.noResults") : t("quickJump.resultsCount", { count: total });

    return (
        <div data-testid="quick-jump-panel">
            <Input
                ref={inputRef}
                allowClear
                size="large"
                prefix={<SearchOutlined />}
                placeholder={t("quickJump.inputPlaceholder")}
                value={query}
                onChange={(event) => {
                    setQuery(event.target.value);
                    setSelectedIndex(0);
                }}
                onKeyDown={onKeyDown}
                role="combobox"
                aria-label={t("quickJump.inputLabel")}
                aria-autocomplete="list"
                aria-expanded={results.length > 0}
                aria-controls={activeId ? listId : undefined}
                aria-activedescendant={activeId}
                data-testid="quick-jump-input"
            />
            <div role="status" className="sr-only" data-testid="quick-jump-status">
                {status}
            </div>
            {results.length === 0 ? (
                <div className="px-3 py-8 text-center text-slate-500 dark:text-slate-400" data-testid="quick-jump-empty">
                    {t("quickJump.noResults")}
                </div>
            ) : (
                <ul
                    id={listId}
                    role="listbox"
                    aria-label={t("quickJump.resultsLabel")}
                    className="m-0 mt-3 max-h-96 list-none overflow-y-auto p-0"
                    data-testid="quick-jump-list"
                >
                    {results.map((entry, index) => {
                        const active = index === activeIndex;
                        return (
                            <li
                                key={entry.key}
                                id={optionId(index)}
                                role="option"
                                aria-selected={active}
                                // Keep the focus in the input: a click must not blur it before navigating.
                                onMouseDown={(event) => event.preventDefault()}
                                onClick={() => jumpTo(index)}
                                onMouseMove={() => setSelectedIndex(index)}
                                className={`flex cursor-pointer items-baseline gap-2 rounded-md px-3 py-2 ${
                                    active ? "bg-(--cosmian-orange-mid)" : ""
                                }`}
                                data-testid={`quick-jump-option-${entry.key}`}
                            >
                                <span className="font-medium">
                                    <Highlighted text={entry.label} ranges={matchRanges(entry.label, tokens)} />
                                </span>
                                {/* Gray fails 4.5:1 on the tinted active row: the breadcrumb takes the label color there. */}
                                {entry.breadcrumb && (
                                    <span className={`truncate text-xs ${active ? "" : "text-slate-500 dark:text-slate-400"}`}>
                                        <Highlighted text={entry.breadcrumb} ranges={matchRanges(entry.breadcrumb, tokens)} />
                                    </span>
                                )}
                            </li>
                        );
                    })}
                </ul>
            )}
            <div className="mt-3 flex items-center justify-between gap-3 text-xs text-slate-500 dark:text-slate-400">
                <span data-testid="quick-jump-hint">{t("quickJump.hint")}</span>
                {total > QUICK_JUMP_MAX_RESULTS && (
                    <span data-testid="quick-jump-truncated">{t("quickJump.truncated", { count: QUICK_JUMP_MAX_RESULTS })}</span>
                )}
            </div>
        </div>
    );
};

/**
 * Header search field and its Ctrl+K (Cmd+K on macOS) quick jump dialog: one box to reach any page
 * the sidebar offers, in the current language, without opening menus.
 *
 * The shortcut toggles the dialog from anywhere in the application; the visible button remains the
 * always-available alternative for browsers that reserve Ctrl+K.
 */
const QuickJump: React.FC<QuickJumpProps> = (props) => {
    const { t } = useTranslation("layout");
    const [open, setOpen] = useState(false);
    const inputRef = useRef<InputRef>(null);
    const apple = useMemo(isApplePlatform, []);
    const close = useCallback(() => setOpen(false), []);

    useEffect(() => {
        const onKeyDown = (event: KeyboardEvent) => {
            // antd closes on Escape only once the focus is inside the dialog: an Escape pressed
            // right after the click that opened it, before the field takes the focus, would be lost.
            if (event.key === "Escape") return setOpen(false);
            if (!isQuickJumpHotkey(event, apple)) return;
            // Overrides the browser's own Ctrl+K (search bar focus) while the application has focus.
            event.preventDefault();
            setOpen((wasOpen) => !wasOpen);
        };
        window.addEventListener("keydown", onKeyDown);
        return () => window.removeEventListener("keydown", onKeyDown);
    }, [apple]);

    return (
        <>
            <button
                type="button"
                onClick={() => setOpen(true)}
                aria-label={t("quickJump.triggerLabel")}
                aria-haspopup="dialog"
                aria-keyshortcuts={apple ? "Meta+K" : "Control+K"}
                title={t("quickJump.triggerLabel")}
                className="@container flex h-9 w-9 min-w-9 shrink cursor-pointer items-center justify-center gap-2.5 rounded-lg border border-slate-200 bg-slate-100 px-0 text-sm text-slate-600 transition-colors hover:bg-slate-200 lg:w-[clamp(240px,32vw,480px)] lg:justify-between lg:px-3.5 dark:border-[#3f4659] dark:bg-[#242938] dark:text-slate-300 dark:hover:bg-[#2d3347]"
                data-testid="quick-jump-trigger"
            >
                <span className="flex min-w-0 items-center gap-2.5">
                    <SearchOutlined aria-hidden="true" />
                    <span className="hidden truncate lg:inline" data-testid="quick-jump-label">
                        {t("quickJump.triggerLabel")}
                    </span>
                </span>
                {/* Sized on the button itself: a squeezed search field (long white-label brand, small browser font) drops the hint instead of spilling it over the actions. */}
                <span
                    className="ml-3 hidden shrink-0 items-center gap-1 @min-[7rem]:flex"
                    aria-hidden="true"
                    data-testid="quick-jump-shortcut"
                >
                    <kbd className={KBD_CLASS}>{apple ? "⌘" : "Ctrl"}</kbd>
                    <kbd className={KBD_CLASS}>K</kbd>
                </span>
            </button>
            <Modal
                open={open}
                onCancel={close}
                // Reopened during its closing animation, the dialog keeps its frozen content mounted:
                // the panel does not remount, so focus the field once the dialog is shown.
                afterOpenChange={(isOpen) => {
                    if (isOpen) inputRef.current?.focus();
                }}
                title={t("quickJump.dialogTitle")}
                styles={{ header: { height: 0, margin: 0, padding: 0, overflow: "hidden" }, body: { padding: 12 } }}
                style={{ top: 80 }}
                footer={null}
                closable={false}
                destroyOnHidden
                width={640}
            >
                <QuickJumpPanel {...props} inputRef={inputRef} onClose={close} />
            </Modal>
        </>
    );
};

export default QuickJump;
