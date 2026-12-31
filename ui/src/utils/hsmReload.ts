import type { TFunction } from "i18next";

/** Answer of `POST /hsm/reload` (never holds a PIN). */
export interface HsmReloadChanges {
    added: string[];
    removed: string[];
    changed: { prefix: string }[];
    /** Slots, by prefix, whose new PIN the token could not check; absent when there are none. */
    pin_not_verified?: Record<string, number[]>;
}

/** Slots whose new PIN could not be checked, as `prefix: slot, slot; …`; empty when none. */
export const uncheckedPins = (changes: HsmReloadChanges): string =>
    Object.entries(changes.pin_not_verified ?? {})
        .map(([prefix, slots]) => `${prefix}: ${slots.join(", ")}`)
        .join("; ");

/** One line telling what an HSM configuration reload changed. */
export const describeHsmReload = (changes: HsmReloadChanges, t: TFunction): string => {
    const list = (prefixes: string[]) => (prefixes.length > 0 ? prefixes.join(", ") : "-");
    if (changes.added.length + changes.removed.length + changes.changed.length === 0) {
        return t("hsmStatus.reloadUnchanged");
    }
    const done = t("hsmStatus.reloadDone", {
        added: list(changes.added),
        removed: list(changes.removed),
        changed: list(changes.changed.map((c) => c.prefix)),
    });
    const unchecked = uncheckedPins(changes);
    return unchecked ? `${done} ${t("hsmStatus.reloadPinNotVerified", { slots: unchecked })}` : done;
};
