import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";

import EventSubscriptions from "../../src/actions/Events/EventSubscriptions";
import { smokeRender } from "./test-utils";

type Reply = { status: number; body: unknown };
type Handler = (method: string, init?: RequestInit) => Reply;

const SUBSCRIPTION = {
    id: "sub-1",
    owner: "officer",
    created_at: 0,
    url: "https://hooks.example.com/kms",
    event_types: [],
    object_types: [],
    tags: [],
};

/** Routes `/events/*` requests to `routes` (by pathname) and records every one of them. */
const stubEvents = (routes: Record<string, Handler>): { method: string; path: string }[] => {
    const calls: { method: string; path: string }[] = [];
    const fallback = globalThis.fetch;
    vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url, "http://localhost");
        if (!url.pathname.startsWith("/events/")) return fallback(input, init);
        const method = init?.method ?? "GET";
        calls.push({ method, path: url.pathname });
        const handler = routes[url.pathname];
        const { status, body } = handler ? handler(method, init) : { status: 404, body: "not found" };
        return new Response(typeof body === "string" ? body : JSON.stringify(body), {
            status,
            headers: { "Content-Type": typeof body === "string" ? "text/plain" : "application/json" },
        });
    });
    return calls;
};

const ok = (body: unknown): Reply => ({ status: 200, body });

test("subscribing shows the signing secret and refreshes the list", async () => {
    let subscriptions: unknown[] = [];
    const calls = stubEvents({
        "/events/subscriptions": (method) => {
            if (method !== "POST") return ok(subscriptions);
            subscriptions = [SUBSCRIPTION];
            return ok({ id: "sub-1", signing_secret: "whsec-123" });
        },
        "/events/dead_letters": () => ok([]),
    });
    smokeRender(<EventSubscriptions />);
    await waitFor(() => expect(calls.filter((c) => c.method === "GET")).toHaveLength(2));

    fireEvent.change(screen.getByTestId("events-url"), { target: { value: SUBSCRIPTION.url } });
    fireEvent.click(screen.getByTestId("events-submit"));

    expect(await screen.findByText(/whsec-123/)).toBeInTheDocument();
    expect(await screen.findByText(SUBSCRIPTION.url)).toBeInTheDocument();
    // empty filters mean every event type and object type
    expect(screen.getAllByText("all")).toHaveLength(2);
});

test("deleting a subscription sends DELETE to its path and refreshes both lists", async () => {
    let subscriptions: unknown[] = [SUBSCRIPTION];
    const calls = stubEvents({
        "/events/subscriptions": () => ok(subscriptions),
        "/events/subscriptions/sub-1": () => {
            subscriptions = [];
            return ok({ success: "subscription sub-1 deleted" });
        },
        "/events/dead_letters": () => ok([]),
    });
    smokeRender(<EventSubscriptions />);

    fireEvent.click(await screen.findByTestId("events-delete"));
    fireEvent.click(await screen.findByRole("button", { name: "OK" }));

    expect(await screen.findByText("subscription sub-1 deleted")).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByText(SUBSCRIPTION.url)).not.toBeInTheDocument());
    expect(calls).toContainEqual({ method: "DELETE", path: "/events/subscriptions/sub-1" });
    const afterDelete = calls.slice(calls.findIndex((c) => c.method === "DELETE") + 1);
    expect(afterDelete.map((c) => c.path)).toEqual(["/events/subscriptions", "/events/dead_letters"]);
});

test("a refused subscription shows the server error and keeps the list", async () => {
    stubEvents({
        "/events/subscriptions": (method) =>
            method === "POST" ? { status: 400, body: "unsafe webhook URL: loopback address" } : ok([SUBSCRIPTION]),
        "/events/dead_letters": () => ok([]),
    });
    smokeRender(<EventSubscriptions />);
    await screen.findByText(SUBSCRIPTION.url);

    fireEvent.change(screen.getByTestId("events-url"), { target: { value: "http://127.0.0.1/hook" } });
    fireEvent.click(screen.getByTestId("events-submit"));

    expect(await screen.findByText(/400: unsafe webhook URL: loopback address/)).toBeInTheDocument();
    expect(screen.getByText(SUBSCRIPTION.url)).toBeInTheDocument();
});

test("a caller who is not a Crypto Officer sees the 403 on first load", async () => {
    stubEvents({
        "/events/subscriptions": () => ({ status: 403, body: "only a Crypto Officer may manage event subscriptions" }),
        "/events/dead_letters": () => ok([]),
    });
    smokeRender(<EventSubscriptions />);

    expect(await screen.findByText(/403: only a Crypto Officer may manage event subscriptions/)).toBeInTheDocument();
});

test("the URL is required before anything is posted", async () => {
    const calls = stubEvents({
        "/events/subscriptions": () => ok([]),
        "/events/dead_letters": () => ok([]),
    });
    const { container } = smokeRender(<EventSubscriptions />);
    await waitFor(() => expect(calls).toHaveLength(2));

    fireEvent.click(screen.getByTestId("events-submit"));

    // the field's `help` text stays in place of the message; the item is flagged instead
    await waitFor(() => expect(container.querySelector(".ant-form-item-has-error #url")).not.toBeNull());
    expect(calls.some((c) => c.method === "POST")).toBe(false);
});
