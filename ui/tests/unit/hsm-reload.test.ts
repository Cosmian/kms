import i18n from "i18next";
import { expect, test } from "vitest";

import { describeHsmReload, uncheckedPins } from "../../src/utils/hsmReload";

const t = i18n.getFixedT("en", "actions");

test("an empty answer says the HSM configuration is unchanged", () => {
    expect(describeHsmReload({ added: [], removed: [], changed: [] }, t)).toBe("The HSM configuration is unchanged.");
});

test("lists the added, removed and changed HSM instances", () => {
    const text = describeHsmReload({ added: ["hsm::softhsm2", "hsm::utimaco"], removed: [], changed: [{ prefix: "hsm" }] }, t);
    expect(text).toBe("HSM configuration reloaded. Added: hsm::softhsm2, hsm::utimaco. Removed: -. Changed: hsm.");
});

test("slots whose new PIN could not be checked are named", () => {
    const changes = { added: [], removed: [], changed: [{ prefix: "hsm" }], pin_not_verified: { hsm: [1, 2] } };
    expect(uncheckedPins(changes)).toBe("hsm: 1, 2");
    expect(describeHsmReload(changes, t)).toContain("could not be checked, another session keeps the token logged in: hsm: 1, 2.");
    expect(uncheckedPins({ added: [], removed: [], changed: [] })).toBe("");
});

test("a model change of one prefix shows the prefix as removed and added", () => {
    const text = describeHsmReload({ added: ["hsm"], removed: ["hsm"], changed: [] }, t);
    expect(text).toContain("Added: hsm.");
    expect(text).toContain("Removed: hsm.");
});
