import { act, renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";

import { useCreateAccess } from "../../src/hooks/useCreateAccess";

const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

/** Stubs the two endpoints the hook reads; `access` answers `/access/create`. */
const stubServer = (authMethod: string, access: () => Response | Promise<Response>) => {
    const fetchStub = vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith("/ui/auth_method")) return json({ auth_method: authMethod });
        if (url.endsWith("/access/create")) return access();
        return json({});
    });
    vi.stubGlobal("fetch", fetchStub);
    return fetchStub;
};

const calledAccessApi = (fetchStub: ReturnType<typeof stubServer>) =>
    fetchStub.mock.calls.some(([input]) => String(input).endsWith("/access/create"));

beforeEach(() => {
    // The unit-test environment enables the DEV mode that short-circuits the auth method lookup.
    vi.stubEnv("VITE_DEV_MODE", "false");
});

afterEach(() => {
    vi.unstubAllEnvs();
});

test("grants access without calling the permissions API when no authentication is configured", async () => {
    const fetchStub = stubServer("None", () => json({ has_create_permission: false }));
    renderHook(() => useCreateAccess("http://kms"));
    await waitFor(() => expect(fetchStub.mock.calls.some(([input]) => String(input).endsWith("/ui/auth_method"))).toBe(true));
    // Let the hook consume the answer before checking that the permissions API stayed untouched.
    await act(async () => {
        await Promise.resolve();
    });
    expect(calledAccessApi(fetchStub)).toBe(false);
});

test("follows the server answer, in both directions, for an authenticated user", async () => {
    stubServer("JWT", () => json({ has_create_permission: false }));
    const { result, rerender } = renderHook(({ url }) => useCreateAccess(url), { initialProps: { url: "http://denied" } });
    await waitFor(() => expect(result.current).toBe(false));

    // The default is optimistic: a new server must flip the value back from the answer, not keep the old one.
    stubServer("JWT", () => json({ has_create_permission: true }));
    rerender({ url: "http://granted" });
    await waitFor(() => expect(result.current).toBe(true));

    stubServer("JWT", () => json({ has_create_permission: false }));
    rerender({ url: "http://denied-again" });
    await waitFor(() => expect(result.current).toBe(false));
});

test("fails closed when the permissions API errors", async () => {
    stubServer("JWT", () => new Response("denied", { status: 403 }));
    const { result } = renderHook(() => useCreateAccess("http://kms"));
    await waitFor(() => expect(result.current).toBe(false));
});

test("ignores the late answer of the previous server once the URL changed", async () => {
    let release!: (response: Response) => void;
    const slow = new Promise<Response>((resolve) => {
        release = resolve;
    });
    const fetchStub = vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith("/ui/auth_method")) return json({ auth_method: "JWT" });
        if (url === "http://old/access/create") return slow;
        if (url === "http://new/access/create") return json({ has_create_permission: true });
        return json({});
    });
    vi.stubGlobal("fetch", fetchStub);
    const { result, rerender } = renderHook(({ url }) => useCreateAccess(url), { initialProps: { url: "http://old" } });
    await waitFor(() => expect(fetchStub.mock.calls.some(([input]) => String(input) === "http://old/access/create")).toBe(true));
    rerender({ url: "http://new" });
    await waitFor(() => expect(fetchStub.mock.calls.some(([input]) => String(input) === "http://new/access/create")).toBe(true));
    await act(async () => {
        release(json({ has_create_permission: false }));
        await slow;
    });
    expect(result.current).toBe(true);
});
