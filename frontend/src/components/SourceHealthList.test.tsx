import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { SourceHealthList } from "./SourceHealthList";
import * as sourcesApi from "../api/sources";

function renderComponent() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <SourceHealthList />
    </QueryClientProvider>
  );
}

const sampleSources = [
  { id: 1, name: "AbuseIPDB", enabled: true, reliability_weight: 0.9, last_success_at: "2026-01-01T00:00:00Z" },
  { id: 2, name: "URLhaus", enabled: true, reliability_weight: 0.8, last_success_at: null },
];

describe("SourceHealthList", () => {
  it("shows a loading message while sources are being fetched", () => {
    vi.spyOn(sourcesApi, "listSources").mockReturnValue(new Promise(() => {}));
    renderComponent();

    expect(screen.getByText(/loading/i)).toBeInTheDocument();
  });

  it("shows an error message when listSources rejects", async () => {
    vi.spyOn(sourcesApi, "listSources").mockRejectedValue(new Error("network error"));
    renderComponent();

    expect(await screen.findByText(/network error/i)).toBeInTheDocument();
  });

  it("renders each source's name and last_success_at, with a 'never' label when null", async () => {
    vi.spyOn(sourcesApi, "listSources").mockResolvedValue(sampleSources);
    renderComponent();

    expect(await screen.findByText("AbuseIPDB")).toBeInTheDocument();
    expect(screen.getByText("2026-01-01T00:00:00Z")).toBeInTheDocument();
    expect(screen.getByText("URLhaus")).toBeInTheDocument();
    expect(screen.getByText(/never/i)).toBeInTheDocument();
  });

  it("labels each column so the analyst can tell what a row's values mean", async () => {
    vi.spyOn(sourcesApi, "listSources").mockResolvedValue(sampleSources);
    renderComponent();
    await screen.findByText("AbuseIPDB");

    expect(screen.getByRole("columnheader", { name: /name/i })).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: /status/i })).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: /reliability/i })).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: /last success/i })).toBeInTheDocument();
  });
});
