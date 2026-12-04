import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { IndicatorDetailPage } from "./IndicatorDetailPage";
import * as indicatorsApi from "../api/indicators";

function renderPage() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={["/indicators/1"]}>
        <Routes>
          <Route path="/indicators/:id" element={<IndicatorDetailPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>
  );
}

const sampleIndicator = {
  id: 1, type: "ipv4", canonical_value: "1.2.3.4", risk_score: 80, severity: "Critical",
  first_seen: "2026-01-01T00:00:00Z", last_seen: "2026-01-02T00:00:00Z",
  observations: [
    { source: "AbuseIPDB", verdict: "malicious", confidence: 0.9, observed_at: "2026-01-01T00:00:00Z" },
    { source: "ThreatFox", verdict: "suspicious", confidence: 0.5, observed_at: "2026-01-02T00:00:00Z" },
  ],
};

describe("IndicatorDetailPage", () => {
  it("preselects the indicator from the URL and lists the results table around it", async () => {
    vi.spyOn(indicatorsApi, "listIndicators").mockResolvedValue([sampleIndicator]);
    vi.spyOn(indicatorsApi, "getIndicator").mockResolvedValue(sampleIndicator);
    renderPage();

    expect(await screen.findByText("1.2.3.4")).toBeInTheDocument();
    expect(screen.getByText("Indicators")).toBeInTheDocument();
  });

  it("renders every observation's source and verdict in the detail panel", async () => {
    vi.spyOn(indicatorsApi, "listIndicators").mockResolvedValue([sampleIndicator]);
    vi.spyOn(indicatorsApi, "getIndicator").mockResolvedValue(sampleIndicator);
    renderPage();

    expect(await screen.findByText("AbuseIPDB")).toBeInTheDocument();
    expect(screen.getAllByText(/malicious/).length).toBeGreaterThan(0);
    expect(screen.getByText("ThreatFox")).toBeInTheDocument();
    expect(screen.getByText(/suspicious/)).toBeInTheDocument();
  });
});
