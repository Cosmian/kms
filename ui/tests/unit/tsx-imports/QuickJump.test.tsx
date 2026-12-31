import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { ConfigProvider } from "antd";
import React, { useState } from "react";
import { useLocation } from "react-router-dom";
import { describe, expect, test } from "vitest";

import QuickJump from "../../../src/components/layout/QuickJump";
import { smokeRender } from "../test-utils";

const LocationProbe: React.FC = () => <div data-testid="location">{useLocation().pathname}</div>;

type RenderOptions = { isFips?: boolean; hasCreateAccess?: boolean };

const renderQuickJump = ({ isFips = false, hasCreateAccess = true }: RenderOptions = {}) =>
    smokeRender(
        // jsdom fires no transitionend, so a closing Modal would stay mounted: disable antd motion.
        <ConfigProvider theme={{ token: { motion: false } }}>
            <QuickJump isFips={isFips} features={undefined} hasCreateAccess={hasCreateAccess} />
            <LocationProbe />
        </ConfigProvider>,
    );

const openWithShortcut = async () => {
    fireEvent.keyDown(window, { key: "k", code: "KeyK", ctrlKey: true });
    return screen.findByTestId("quick-jump-input");
};

const type = (input: HTMLElement, value: string) => fireEvent.change(input, { target: { value } });

describe("QuickJump", () => {
    test("opens from the header button and from Ctrl+K, and Ctrl+K toggles it closed", async () => {
        renderQuickJump();
        expect(screen.queryByTestId("quick-jump-input")).not.toBeInTheDocument();

        fireEvent.click(screen.getByTestId("quick-jump-trigger"));
        expect(await screen.findByTestId("quick-jump-input")).toBeInTheDocument();

        fireEvent.keyDown(window, { key: "k", code: "KeyK", ctrlKey: true });
        await waitFor(() => expect(screen.queryByTestId("quick-jump-input")).not.toBeInTheDocument());

        expect(await openWithShortcut()).toBeInTheDocument();
    });

    test("ignores other shortcuts and held-down repeats", async () => {
        renderQuickJump();
        fireEvent.keyDown(window, { key: "k", code: "KeyK" });
        fireEvent.keyDown(window, { key: "k", code: "KeyK", ctrlKey: true, shiftKey: true });
        fireEvent.keyDown(window, { key: "k", code: "KeyK", ctrlKey: true, repeat: true });
        fireEvent.keyDown(window, { key: "j", code: "KeyJ", ctrlKey: true });
        expect(screen.queryByTestId("quick-jump-input")).not.toBeInTheDocument();
    });

    test("filters as the user types and navigates with the arrow keys and Enter", async () => {
        renderQuickJump();
        const input = await openWithShortcut();
        type(input, "encrypt");

        const options = await screen.findAllByRole("option");
        expect(options.length).toBeGreaterThan(1);
        expect(options[0]).toHaveAttribute("aria-selected", "true");
        expect(input).toHaveAttribute("aria-activedescendant", options[0].id);

        fireEvent.keyDown(input, { key: "ArrowDown" });
        expect(input).toHaveAttribute("aria-activedescendant", options[1].id);
        const target = options[1].getAttribute("data-testid")?.replace("quick-jump-option-", "");
        expect(target).toBeTruthy();

        fireEvent.keyDown(input, { key: "Enter" });
        await waitFor(() => expect(screen.getByTestId("location")).toHaveTextContent(`/${target}`));
        await waitFor(() => expect(screen.queryByTestId("quick-jump-input")).not.toBeInTheDocument());
    });

    test("wraps around at both ends of the list", async () => {
        renderQuickJump();
        const input = await openWithShortcut();
        type(input, "encrypt");
        const options = await screen.findAllByRole("option");

        fireEvent.keyDown(input, { key: "ArrowUp" });
        expect(input).toHaveAttribute("aria-activedescendant", options[options.length - 1].id);
        fireEvent.keyDown(input, { key: "ArrowDown" });
        expect(input).toHaveAttribute("aria-activedescendant", options[0].id);
    });

    test("selects an entry with a click", async () => {
        renderQuickJump();
        const input = await openWithShortcut();
        type(input, "csr");
        fireEvent.click(await screen.findByTestId("quick-jump-option-certificates/certs/generate-csr"));
        await waitFor(() => expect(screen.getByTestId("location")).toHaveTextContent("/certificates/certs/generate-csr"));
    });

    test("does not act on Enter or arrows while an input method is composing", async () => {
        renderQuickJump();
        const input = await openWithShortcut();
        type(input, "encrypt");
        const options = await screen.findAllByRole("option");

        fireEvent.keyDown(input, { key: "ArrowDown", isComposing: true });
        fireEvent.keyDown(input, { key: "Enter", isComposing: true });
        fireEvent.keyDown(input, { key: "Enter", keyCode: 229 });
        expect(input).toHaveAttribute("aria-activedescendant", options[0].id);
        expect(screen.getByTestId("location")).toHaveTextContent(/^\/$/);
        expect(screen.getByTestId("quick-jump-input")).toBeInTheDocument();
    });

    test("announces the count and shows an empty state when nothing matches", async () => {
        renderQuickJump();
        const input = await openWithShortcut();
        type(input, "csr");
        await waitFor(() => expect(screen.getByTestId("quick-jump-status")).toHaveTextContent(/^\d+ results?$/));

        type(input, "zzzz-no-such-page");
        expect(await screen.findByTestId("quick-jump-empty")).toBeInTheDocument();
        expect(screen.getByTestId("quick-jump-status")).toHaveTextContent("No matching page or tool.");
        expect(screen.queryByRole("listbox")).not.toBeInTheDocument();
        expect(input).toHaveAttribute("aria-expanded", "false");
        // Enter with nothing to open must neither navigate nor close the dialog.
        fireEvent.keyDown(input, { key: "Enter" });
        expect(screen.getByTestId("location")).toHaveTextContent(/^\/$/);
        expect(screen.getByTestId("quick-jump-input")).toBeInTheDocument();
    });

    test("starts every opening with an empty search showing the top-level pages", async () => {
        renderQuickJump();
        let input = await openWithShortcut();
        type(input, "csr");
        fireEvent.keyDown(window, { key: "k", code: "KeyK", ctrlKey: true });
        await waitFor(() => expect(screen.queryByTestId("quick-jump-input")).not.toBeInTheDocument());

        input = await openWithShortcut();
        expect(input).toHaveValue("");
        expect(await screen.findByTestId("quick-jump-option-locate")).toBeInTheDocument();
        expect(screen.queryByTestId("quick-jump-option-sym/keys/create")).not.toBeInTheDocument();
    });

    test("hides pages that do not exist in FIPS mode but keeps the others", async () => {
        const { unmount } = renderQuickJump({ isFips: true });
        let input = await openWithShortcut();
        type(input, "openpgp");
        expect(await screen.findByTestId("quick-jump-empty")).toBeInTheDocument();
        type(input, "ml-kem");
        expect(await screen.findByTestId("quick-jump-option-pqc/encapsulate")).toBeInTheDocument();
        unmount();

        renderQuickJump({ isFips: false });
        input = await openWithShortcut();
        type(input, "openpgp");
        expect(await screen.findByTestId("quick-jump-option-pgp/encrypt")).toBeInTheDocument();
    });

    test("does not offer Create and Import pages without the Create right", async () => {
        const { unmount } = renderQuickJump({ hasCreateAccess: false });
        let input = await openWithShortcut();
        type(input, "rsa");
        await screen.findAllByRole("option");
        expect(screen.queryByTestId("quick-jump-option-rsa/keys/create")).not.toBeInTheDocument();
        expect(screen.queryByTestId("quick-jump-option-rsa/keys/import")).not.toBeInTheDocument();
        expect(screen.getByTestId("quick-jump-option-rsa/keys/rekey")).toBeInTheDocument();
        unmount();

        renderQuickJump({ hasCreateAccess: true });
        input = await openWithShortcut();
        type(input, "rsa");
        expect(await screen.findByTestId("quick-jump-option-rsa/keys/create")).toBeInTheDocument();
    });

    test("keeps a valid selection when the list shrinks under an open dialog", async () => {
        const Harness: React.FC = () => {
            const [hasCreateAccess, setHasCreateAccess] = useState(true);
            return (
                <>
                    <button data-testid="revoke-create-right" onClick={() => setHasCreateAccess(false)} />
                    <QuickJump isFips={false} features={undefined} hasCreateAccess={hasCreateAccess} />
                    <LocationProbe />
                </>
            );
        };
        smokeRender(<Harness />);
        const input = await openWithShortcut();
        type(input, "rsa keys");
        const before = (await screen.findAllByRole("option")).length;
        // ArrowUp from the first row wraps to the last one.
        fireEvent.keyDown(input, { key: "ArrowUp" });

        fireEvent.click(screen.getByTestId("revoke-create-right"));
        await waitFor(() => expect(screen.getAllByRole("option").length).toBeLessThan(before));

        const options = screen.getAllByRole("option");
        const last = options[options.length - 1];
        expect(input.getAttribute("aria-activedescendant")).toBe(last.id);
        expect(last).toHaveAttribute("aria-selected", "true");
        fireEvent.keyDown(input, { key: "Enter" });
        const target = last.getAttribute("data-testid")?.replace("quick-jump-option-", "");
        await waitFor(() => expect(screen.getByTestId("location")).toHaveTextContent(`/${target}`));
    });

    test("highlights the typed text in the label or the breadcrumb, and nothing for a hidden match", async () => {
        renderQuickJump();
        const input = await openWithShortcut();
        const matches = (key: string) =>
            within(screen.getByTestId(`quick-jump-option-${key}`))
                .queryAllByTestId("quick-jump-match")
                .map((mark) => mark.textContent);

        type(input, "ellip");
        await screen.findByTestId("quick-jump-option-ec/keys/create");
        expect(matches("ec/keys/create")).toEqual(["Ellip"]);

        type(input, "import");
        await screen.findByTestId("quick-jump-option-sym/keys/import");
        expect(matches("sym/keys/import")).toEqual(["Import"]);

        type(input, "ml-kem");
        await screen.findByTestId("quick-jump-option-pqc/encapsulate");
        expect(matches("pqc/encapsulate")).toEqual([]);
    });

    test("ranks unified workspaces first for encrypt, create, import, key, aes, and rsa", async () => {
        renderQuickJump();
        const input = await openWithShortcut();
        const firstOptionKey = async (query: string) => {
            type(input, query);
            const options = await screen.findAllByRole("option");
            return options[0].getAttribute("data-testid")?.replace("quick-jump-option-", "");
        };

        expect(await firstOptionKey("encrypt")).toBe("crypto-studio");
        expect(await firstOptionKey("create")).toBe("create-import");
        expect(await firstOptionKey("import")).toBe("create-import");
        expect(await firstOptionKey("key")).toBe("create-import");
        expect(await firstOptionKey("aes")).toBe("create-import");
        expect(await firstOptionKey("rsa")).toBe("create-import");

        // "create certificate" finds Certify instead of Create / Import (which only imports certificates).
        expect(await firstOptionKey("create certificate")).toBe("certificates/certs/certify");
        expect(screen.queryByTestId("quick-jump-option-create-import")).not.toBeInTheDocument();
    });
});
