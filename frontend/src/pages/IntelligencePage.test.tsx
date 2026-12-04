import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { IntelligencePage } from "./IntelligencePage";
import * as indicatorsApi from "../api/indicators";
import * as sourcesApi from "../api/sources";

function renderPage() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>
        <IntelligencePage />
      </MemoryRouter>
    </QueryClientProvider>
  );
}

const sampleFinding = {
  id: 1, type: "ipv4", canonical_value: "93.184.216.34", risk_score: 85, severity: "Critical",
  first_seen: "2026-01-01T00:00:00Z", last_seen: "2026-01-02T00:00:00Z",
  latest_source: "threatfox", latest_verdict: "malicious", latest_confidence: 0.9,
};

const sampleSearchResult = {
  id: 2, type: "domain", canonical_value: "malicious-payload-host.test", risk_score: 100, severity: "Critical",
  first_seen: "2026-01-01T00:00:00Z", last_seen: "2026-01-02T00:00:00Z",
};

function mockBaseline() {
  vi.spyOn(indicatorsApi, "getIndicatorFindings").mockResolvedValue([sampleFinding]);
  vi.spyOn(sourcesApi, "listSources").mockResolvedValue([]);
}

describe("IntelligencePage", () => {
  it("highlights the IP pill when typing a value that auto-detects as an IP", async () => {
    mockBaseline();
    renderPage();

    fireEvent.change(screen.getByPlaceholderText(/search/i), { target: { value: "93.184.216.34" } });

    await waitFor(() => {
      expect(screen.getByRole("button", { name: "IP" })).toHaveAttribute("aria-pressed", "true");
    });
    expect(screen.getByRole("button", { name: "URL" })).toHaveAttribute("aria-pressed", "false");
  });

  it("highlights the URL pill when typing a value that auto-detects as a URL", async () => {
    mockBaseline();
    renderPage();

    fireEvent.change(screen.getByPlaceholderText(/search/i), {
      target: { value: "http://malicious-payload-host.test/drop/r4z0r.exe" },
    });

    await waitFor(() => {
      expect(screen.getByRole("button", { name: "URL" })).toHaveAttribute("aria-pressed", "true");
    });
  });

  it("lets a manual pill click override the auto-detected type", async () => {
    mockBaseline();
    vi.spyOn(indicatorsApi, "listIndicators").mockResolvedValue([]);
    renderPage();

    fireEvent.change(screen.getByPlaceholderText(/search/i), { target: { value: "93.184.216.34" } });
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "IP" })).toHaveAttribute("aria-pressed", "true");
    });

    fireEvent.click(screen.getByRole("button", { name: "URL" }));

    expect(screen.getByRole("button", { name: "URL" })).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByRole("button", { name: "IP" })).toHaveAttribute("aria-pressed", "false");
  });

  it("renders Recommended Intelligence cards from getIndicatorFindings when the search box is empty", async () => {
    mockBaseline();
    renderPage();

    expect(await screen.findByText(/Recommended Intelligence/i)).toBeInTheDocument();
    expect(await screen.findByText(/Critical severity finding: 93\.184\.216\.34/)).toBeInTheDocument();
  });

  it("queries listIndicators with the detected type and renders search results instead", async () => {
    mockBaseline();
    const searchSpy = vi.spyOn(indicatorsApi, "listIndicators").mockResolvedValue([sampleSearchResult]);
    renderPage();

    fireEvent.change(screen.getByPlaceholderText(/search/i), { target: { value: "malicious-payload-host.test" } });

    await waitFor(() => {
      expect(searchSpy).toHaveBeenCalledWith("domain", 0, "malicious-payload-host.test");
    });
    expect(await screen.findByText(/Search results/i)).toBeInTheDocument();
    expect(screen.getByText(/malicious-payload-host\.test/)).toBeInTheDocument();
    expect(screen.queryByText(/Recommended Intelligence/i)).not.toBeInTheDocument();
  });

  it("shows 'No matches found.' when a search resolves to an empty array", async () => {
    mockBaseline();
    vi.spyOn(indicatorsApi, "listIndicators").mockResolvedValue([]);
    renderPage();

    fireEvent.change(screen.getByPlaceholderText(/search/i), { target: { value: "nothing-here.test" } });

    expect(await screen.findByText(/No matches found/i)).toBeInTheDocument();
  });
});
