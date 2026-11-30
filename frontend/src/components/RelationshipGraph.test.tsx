import { describe, it, expect, beforeAll } from "vitest";
import { render, screen } from "@testing-library/react";
import { RelationshipGraph } from "./RelationshipGraph";

// jsdom's canvas has no real 2D context; force-graph only needs these
// no-op methods to initialize without throwing. Real browsers provide
// a working canvas, so this is a test-environment stub, not a product gap.
beforeAll(() => {
  const stubContext = new Proxy(
    {},
    { get: () => () => ({ width: 0 }) }
  ) as unknown as CanvasRenderingContext2D;
  HTMLCanvasElement.prototype.getContext = (() =>
    stubContext) as unknown as typeof HTMLCanvasElement.prototype.getContext;
});

const sampleRelationship = {
  direction: "outbound",
  relation_type: "hosted_on",
  related_indicator_id: 2,
  related_indicator_type: "ip",
  related_indicator_value: "1.2.3.4",
};

describe("RelationshipGraph", () => {
  it("renders the graph without throwing when relationships exist", () => {
    render(<RelationshipGraph indicatorId={1} indicatorLabel="url: http://evil.test" relationships={[sampleRelationship]} />);

    expect(screen.queryByText(/no relationships found/i)).not.toBeInTheDocument();
  });

  it("shows a 'no relationships found' message for an empty array", () => {
    render(<RelationshipGraph indicatorId={1} indicatorLabel="url: http://evil.test" relationships={[]} />);

    expect(screen.getByText(/no relationships found/i)).toBeInTheDocument();
  });
});
