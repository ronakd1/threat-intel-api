import { describe, it, expect } from "vitest";
import { buildGraphData } from "./buildGraphData";
import type { RelationshipOut } from "../api/indicators";

const relationship: RelationshipOut = {
  direction: "outbound",
  relation_type: "hosted_on",
  related_indicator_id: 2,
  related_indicator_type: "ipv4",
  related_indicator_value: "1.2.3.4",
};

describe("buildGraphData", () => {
  it("labels the current indicator with the given label, not a bare id", () => {
    const { nodes } = buildGraphData(1, "url: http://evil.test", [relationship]);

    const currentNode = nodes.find((n) => n.id === "1");
    expect(currentNode?.name).toBe("url: http://evil.test");
  });

  it("labels a related node with its type and value, not a bare id", () => {
    const { nodes } = buildGraphData(1, "url: http://evil.test", [relationship]);

    const relatedNode = nodes.find((n) => n.id === "2");
    expect(relatedNode?.name).toBe("ipv4: 1.2.3.4");
  });

  it("carries the relation_type on each link for a hover label", () => {
    const { links } = buildGraphData(1, "url: http://evil.test", [relationship]);

    expect(links[0]).toMatchObject({ source: "1", target: "2", label: "hosted_on" });
  });
});
