import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";

import CertificateExpiry from "../../src/actions/Certificates/CertificateExpiry";
import { smokeRender } from "./test-utils";

const PAGE_SIZE = 50;
const TOTAL = 120;

test("a new search goes back to page 1, in the request and in the pagination", async () => {
    const requestedPages: string[] = [];
    const fallback = globalThis.fetch;
    vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url, "http://localhost");
        if (url.pathname !== "/certificates") return fallback(input, init);
        const page = Number(url.searchParams.get("page"));
        requestedPages.push(String(page));
        const first = (page - 1) * PAGE_SIZE;
        const certificates = Array.from({ length: Math.min(PAGE_SIZE, TOTAL - first) }, (_, i) => ({
            uid: `cert-${first + i}`,
            subject: `CN=device-${first + i}`,
            expiry: "2030-01-01T00:00:00Z",
            days_remaining: 10,
            state: "Active",
        }));
        return new Response(JSON.stringify({ total: TOTAL, certificates }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
        });
    });

    const { container } = smokeRender(<CertificateExpiry />);
    const activePage = () => container.querySelector(".ant-pagination-item-active")?.getAttribute("title");
    const search = screen.getByRole("button", { name: "List certificates" });

    fireEvent.click(search);
    await screen.findByText("cert-0");
    fireEvent.click(await screen.findByTitle("2"));
    await screen.findByText("cert-50");
    expect(activePage()).toBe("2");

    // Rows render before the loading flag clears; a click on a loading antd Button is ignored.
    await waitFor(() => expect(search).not.toHaveClass("ant-btn-loading"));
    fireEvent.click(search);
    await screen.findByText("cert-0");
    await waitFor(() => expect(activePage()).toBe("1"));
    expect(requestedPages).toEqual(["1", "2", "1"]);
});
