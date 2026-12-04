import { describe, it, expect } from "vitest";
import { detectIndicatorType } from "./detectIndicatorType";

describe("detectIndicatorType", () => {
  it("detects ipv4", () => {
    expect(detectIndicatorType("93.184.216.34")).toBe("ipv4");
  });

  it("detects ipv6", () => {
    expect(detectIndicatorType("2001:db8::1")).toBe("ipv6");
  });

  it("detects url", () => {
    expect(detectIndicatorType("http://malicious-payload-host.test/drop/r4z0r.exe")).toBe("url");
  });

  it("detects hash", () => {
    expect(detectIndicatorType("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2")).toBe("hash");
  });

  it("detects domain", () => {
    expect(detectIndicatorType("malicious-payload-host.test")).toBe("domain");
  });

  it("falls back to some type instead of throwing on an ambiguous value", () => {
    expect(() => detectIndicatorType("random-string-123")).not.toThrow();
    expect(detectIndicatorType("random-string-123")).toBe("domain");
  });
});
