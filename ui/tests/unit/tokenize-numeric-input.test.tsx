import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, type Mock, test, vi } from "vitest";

import TokenizeAggregateNumberForm from "../../src/actions/Tokenize/TokenizeAggregateNumber";
import { smokeRender } from "./test-utils";

/** Renders the form, answers every request with a result, types `data` and submits. */
const submit = (data: string): Mock<typeof fetch> => {
    const fetchStub = vi.fn<typeof fetch>(async () => new Response(JSON.stringify({ result: 1200 }), { status: 200 }));
    vi.stubGlobal("fetch", fetchStub);
    smokeRender(<TokenizeAggregateNumberForm />, { initialUserId: "tester" });
    fireEvent.change(screen.getByPlaceholderText("e.g. 1234"), { target: { value: data } });
    fireEvent.click(screen.getByTestId("submit-btn"));
    return fetchStub;
};

const tokenizeBodies = (fetchStub: Mock<typeof fetch>) =>
    fetchStub.mock.calls
        .filter(([input]) => String(input).endsWith("/tokenize/aggregate-number"))
        .map(([, init]) => JSON.parse(String(init?.body)));

afterEach(() => {
    vi.unstubAllGlobals();
});

test("aggregate number shows the validation error and sends nothing for trailing junk", async () => {
    const fetchStub = submit("12abc");
    expect(await screen.findByText("Please enter a valid number")).toBeInTheDocument();
    expect(tokenizeBodies(fetchStub)).toEqual([]);
});

test("aggregate number sends the parsed integer for a valid input", async () => {
    const fetchStub = submit(" 1234 ");
    await waitFor(() => expect(tokenizeBodies(fetchStub)).toEqual([{ data: 1234, data_type: "integer", power_of_ten: 2 }]));
});
