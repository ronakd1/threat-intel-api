import { describe, it, expect, vi } from "vitest";
import * as client from "./client";
import { listIndicators } from "./indicators";

describe("listIndicators", () => {
  it("includes both type and q in the querystring when both are given", async () => {
    const spy = vi.spyOn(client, "apiFetch").mockResolvedValue([]);

    await listIndicators("domain", 0, "malicious-payload");

    const calledUrl = spy.mock.calls[0][0] as string;
    expect(calledUrl).toContain("type=domain");
    expect(calledUrl).toContain("q=malicious-payload");
  });
});
