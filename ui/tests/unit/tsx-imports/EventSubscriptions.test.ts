import { screen } from "@testing-library/react";
import React from "react";
import { expect, test } from "vitest";

import EventSubscriptions from "../../../src/actions/Events/EventSubscriptions";
import { smokeRender } from "../test-utils";

test("renders EventSubscriptions", () => {
    smokeRender(React.createElement(EventSubscriptions));
    expect(screen.getByRole("heading", { name: "Event notifications" })).toBeInTheDocument();
});
