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

const sampleSources = [
  { id: 1, name: "AbuseIPDB", enabled: true, reliability_weight: 0.9, last_success_at: "2026-01-01T00:00:00Z" },
  { id: 2, name: "URLhaus", enabled: true, reliability_weight: 0.8, last_success_at: null },
];

describe("SourcesPage", () => {
  it("renders each source's name and last_success_at, with a 'never' label when null", async () => {
    vi.spyOn(sourcesApi, "listSources").mockResolvedValue(sampleSources);
    renderPage();

    expect(await screen.findByText("AbuseIPDB")).toBeInTheDocument();
    expect(screen.getByText("2026-01-01T00:00:00Z")).toBeInTheDocument();
    expect(screen.getByText("URLhaus")).toBeInTheDocument();
    expect(screen.getByText(/never/i)).toBeInTheDocument();
  });
});
