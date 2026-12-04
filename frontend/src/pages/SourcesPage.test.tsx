import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { SourcesPage } from "./SourcesPage";
import * as sourcesApi from "../api/sources";

function renderPage() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <SourcesPage />
    </QueryClientProvider>
  );
}

describe("SourcesPage", () => {
  it("renders the page heading and the source health list", async () => {
    vi.spyOn(sourcesApi, "listSources").mockResolvedValue([
      { id: 1, name: "AbuseIPDB", enabled: true, reliability_weight: 0.9, last_success_at: null },
    ]);
    renderPage();

    expect(screen.getByRole("heading", { name: "Sources" })).toBeInTheDocument();
    expect(await screen.findByText("AbuseIPDB")).toBeInTheDocument();
  });
});
