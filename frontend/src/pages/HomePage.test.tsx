import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { HomePage } from "./HomePage";
import * as statsApi from "../api/stats";
import * as sourcesApi from "../api/sources";

function renderPage() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <HomePage />
    </QueryClientProvider>
  );
}

describe("HomePage", () => {
  it("renders all three stat cards when open_alerts_count is present", async () => {
    vi.spyOn(statsApi, "getStats").mockResolvedValue({ indicators_count: 2775, sources_count: 2, open_alerts_count: 1 });
    vi.spyOn(sourcesApi, "listSources").mockResolvedValue([]);
    renderPage();

    expect(await screen.findByText("2775")).toBeInTheDocument();
    expect(screen.getByText("2")).toBeInTheDocument();
    expect(screen.getByText("1")).toBeInTheDocument();
  });

  it("omits the open-alerts card, without an error, when open_alerts_count is null", async () => {
    vi.spyOn(statsApi, "getStats").mockResolvedValue({ indicators_count: 2775, sources_count: 2, open_alerts_count: null });
    vi.spyOn(sourcesApi, "listSources").mockResolvedValue([]);
    renderPage();

    expect(await screen.findByText("2775")).toBeInTheDocument();
    expect(screen.queryByText(/open alert/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/error|failed/i)).not.toBeInTheDocument();
  });

  it("renders the SourceHealthList content", async () => {
    vi.spyOn(statsApi, "getStats").mockResolvedValue({ indicators_count: 2775, sources_count: 1, open_alerts_count: 1 });
    vi.spyOn(sourcesApi, "listSources").mockResolvedValue([
      { id: 1, name: "AbuseIPDB", enabled: true, reliability_weight: 0.9, last_success_at: null },
    ]);
    renderPage();

    expect(await screen.findByText("AbuseIPDB")).toBeInTheDocument();
  });
});
