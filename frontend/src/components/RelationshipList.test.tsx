import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { RelationshipList } from "./RelationshipList";

const sampleRelationship = {
  direction: "outbound",
  relation_type: "hosted_on",
  related_indicator_id: 2,
  related_indicator_type: "ipv4",
  related_indicator_value: "93.184.216.34",
};

describe("RelationshipList", () => {
  it("renders the relation type, the related indicator, and a link to it", () => {
    render(
      <MemoryRouter>
        <RelationshipList relationships={[sampleRelationship]} />
      </MemoryRouter>
    );

    expect(screen.getByText(/hosted_on/)).toBeInTheDocument();
    expect(screen.getByText(/ipv4: 93.184.216.34/)).toBeInTheDocument();
    expect(screen.getByRole("link")).toHaveAttribute("href", "/indicators/2");
  });

  it("shows 'No relationships found.' for an empty array", () => {
    render(
      <MemoryRouter>
        <RelationshipList relationships={[]} />
      </MemoryRouter>
    );

    expect(screen.getByText("No relationships found.")).toBeInTheDocument();
  });
});
