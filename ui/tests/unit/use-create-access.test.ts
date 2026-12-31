import { act, renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";

import { useCreateAccess } from "../../src/hooks/useCreateAccess";

const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

/** Stubs the server; `access` answers `/access/create`. */
const stubServer = (access: () => Response | Promise<Response>) => {
    const fetchStub = vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith("/ui/auth_method")) return json({ auth_method: "JWT" });
        if (url.endsWith("/access/create")) return access();
        return json({});
    });
    vi.stubGlobal("fetch", fetchStub);
    return fetchStub;
};

const called = (fetchStub: ReturnType<typeof stubServer>, path: string) =>
    fetchStub.mock.calls.some(([input]) => String(input).endsWith(path));

beforeEach(() => {
    // DEV mode short-circuits auth lookups in utils; run as a real deployment would.
    vi.stubEnv("VITE_DEV_MODE", "false");
});

afterEach(() => {
    vi.unstubAllEnvs();
});

test("grants access without calling the server when no authentication is configured", async () => {
    const fetchStub = stubServer(() => json({ has_create_permission: false }));
    const { result } = renderHook(() => useCreateAccess("http://kms", "None"));
    await act(async () => {
        await Promise.resolve();
    });
    expect(result.current).toBe(true);
    expect(fetchStub).not.toHaveBeenCalled();
});

test("follows the server answer, in both directions, for an authenticated user", async () => {
    const fetchStub = stubServer(() => json({ has_create_permission: false }));
    const { result, rerender } = renderHook(({ url }) => useCreateAccess(url, "JWT"), { initialProps: { url: "http://denied" } });
    await waitFor(() => expect(result.current).toBe(false));
    // The caller already knows the auth method: asking the server again would delay every refresh.
    expect(called(fetchStub, "/ui/auth_method")).toBe(false);

    // The default is optimistic: a new server must flip the value back from the answer, not keep the old one.
    stubServer(() => json({ has_create_permission: true }));
    rerender({ url: "http://granted" });
    await waitFor(() => expect(result.current).toBe(true));

    stubServer(() => json({ has_create_permission: false }));
    rerender({ url: "http://denied-again" });
    await waitFor(() => expect(result.current).toBe(false));
});

test("asks the server again when the refresh key changes", async () => {
    let allowed = false;
    const fetchStub = stubServer(() => json({ has_create_permission: allowed }));
    const { result, rerender } = renderHook(({ key }) => useCreateAccess("http://kms", "JWT", key), { initialProps: { key: 0 } });
    await waitFor(() => expect(result.current).toBe(false));

    allowed = true;
    rerender({ key: 1 });
    await waitFor(() => expect(result.current).toBe(true));
    expect(fetchStub.mock.calls.filter(([input]) => String(input).endsWith("/access/create"))).toHaveLength(2);
});

test("fails closed when the permissions API errors", async () => {
    stubServer(() => new Response("denied", { status: 403 }));
    const { result } = renderHook(() => useCreateAccess("http://kms", "JWT"));
    await waitFor(() => expect(result.current).toBe(false));
});

test("ignores the late answer of the previous server once the URL changed", async () => {
    let release!: (response: Response) => void;
    const slow = new Promise<Response>((resolve) => {
        release = resolve;
    });
    const fetchStub = vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url === "http://old/access/create") return slow;
        if (url === "http://new/access/create") return json({ has_create_permission: true });
        return json({});
    });
    vi.stubGlobal("fetch", fetchStub);
    const { result, rerender } = renderHook(({ url }) => useCreateAccess(url, "JWT"), { initialProps: { url: "http://old" } });
    await waitFor(() => expect(fetchStub.mock.calls.some(([input]) => String(input) === "http://old/access/create")).toBe(true));
    rerender({ url: "http://new" });
    await waitFor(() => expect(fetchStub.mock.calls.some(([input]) => String(input) === "http://new/access/create")).toBe(true));
    await act(async () => {
        release(json({ has_create_permission: false }));
        await slow;
    });
    expect(result.current).toBe(true);
});
