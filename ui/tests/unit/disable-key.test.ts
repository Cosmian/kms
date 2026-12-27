import { fireEvent, screen, waitFor } from "@testing-library/react";
import React from "react";
import { describe, expect, test, vi } from "vitest";

import DisableForm from "../../src/actions/Objects/ObjectsDisable";
import { smokeRender } from "./test-utils";

interface Sent {
    url: string;
    body: unknown;
}

/** Stub fetch, answer the kill-switch endpoints and record what the page posts. */
const captureKillSwitchRequests = (): Sent[] => {
    const sent: Sent[] = [];
    vi.stubGlobal(
        "fetch",
        vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
            const url = String(input);
            if (url.endsWith("/keys/disable") || url.endsWith("/keys/enable")) {
                sent.push({ url, body: JSON.parse(String(init?.body)) });
                return new Response(JSON.stringify({ unique_identifiers: ["key-1"] }), {
                    status: 200,
                    headers: { "Content-Type": "application/json" },
                });
            }
            return new Response("{}", { status: 200 });
        }),
    );
    return sent;
};

describe("Disable / Enable key (kill-switch) page", () => {
    test("disable posts the key id to /keys/disable and reports the result", async () => {
        const sent = captureKillSwitchRequests();
        smokeRender(React.createElement(DisableForm, { action: "disable" }));

        fireEvent.change(screen.getByPlaceholderText("Enter key ID"), { target: { value: "key-1" } });
        fireEvent.click(screen.getByRole("button", { name: "Disable key(s)" }));

        await waitFor(() => expect(sent).toHaveLength(1));
        expect(sent[0].url.endsWith("/keys/disable")).toBe(true);
        expect(sent[0].body).toEqual({ unique_identifier: "key-1" });
        await waitFor(() => expect(screen.getByTestId("response-output").textContent).toMatch(/1 object\(s\) disabled: key-1/));
    });

    test("enable posts to /keys/enable", async () => {
        const sent = captureKillSwitchRequests();
        smokeRender(React.createElement(DisableForm, { action: "enable" }));

        fireEvent.change(screen.getByPlaceholderText("Enter key ID"), { target: { value: "key-1" } });
        fireEvent.click(screen.getByRole("button", { name: "Enable key(s)" }));

        await waitFor(() => expect(sent).toHaveLength(1));
        expect(sent[0].url.endsWith("/keys/enable")).toBe(true);
    });

    test("without key id or tags nothing is sent", async () => {
        const sent = captureKillSwitchRequests();
        smokeRender(React.createElement(DisableForm, { action: "disable" }));

        fireEvent.click(screen.getByRole("button", { name: "Disable key(s)" }));

        await waitFor(() => expect(screen.getByTestId("response-output").textContent).toMatch(/Missing key identifier or tags/));
        expect(sent).toHaveLength(0);
    });
});
