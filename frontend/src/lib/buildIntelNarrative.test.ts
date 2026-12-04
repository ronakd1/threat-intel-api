import { describe, it, expect } from "vitest";
import { buildIntelNarrative } from "./buildIntelNarrative";

describe("buildIntelNarrative", () => {
  it("categorizes a hash-type finding as Malware and mentions source/confidence", () => {
    const narrative = buildIntelNarrative({
      type: "hash",
      canonical_value: "a1b2c3d4",
      severity: "Critical",
      risk_score: 100,
      latest_source: "malwarebazaar",
      latest_verdict: "malicious",
      latest_confidence: 1.0,
    });

    expect(narrative.category).toBe("Malware");
    expect(narrative.excerpt).toMatch(/malwarebazaar/i);
    expect(narrative.excerpt).toMatch(/100%|1\.0|confidence/i);
  });

  it("categorizes an ipv4-type finding as Infrastructure", () => {
    const narrative = buildIntelNarrative({
      type: "ipv4",
      canonical_value: "93.184.216.34",
      severity: "High",
      risk_score: 70,
      latest_source: "abuseipdb",
      latest_verdict: "malicious",
      latest_confidence: 0.8,
    });

    expect(narrative.category).toBe("Infrastructure");
    expect(narrative.headline).toMatch(/93\.184\.216\.34/);
  });

  it("degrades gracefully when latest_source/verdict/confidence are absent", () => {
    expect(() =>
      buildIntelNarrative({
        type: "domain",
        canonical_value: "example.test",
        severity: "Unknown",
        risk_score: null,
      })
    ).not.toThrow();
  });
});
