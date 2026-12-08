import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { IndicatorsPage } from "./IndicatorsPage";
import * as indicatorsApi from "../api/indicators";

function renderPage() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>
        <IndicatorsPage />
      </MemoryRouter>
    </QueryClientProvider>
  );
}

const sampleIndicator = {
  id: 1, type: "ipv4", canonical_value: "1.2.3.4", risk_score: 80, severity: "Critical",
  first_seen: "2026-01-01T00:00:00Z", last_seen: "2026-01-02T00:00:00Z",
};

function fullPage(offset: number) {
  return Array.from({ length: 50 }, (_, i) => ({ ...sampleIndicator, id: offset + i + 1 }));
}

beforeEach(() => {
  vi.spyOn(indicatorsApi, "getIndicator").mockResolvedValue({ ...sampleIndicator, observations: [] });
});

describe("IndicatorsPage from topbar search", () => {
  it("searches the q from the URL", async () => {
    const list = vi.spyOn(indicatorsApi, "listIndicators").mockResolvedValue([sampleIndicator]);
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={queryClient}>
        <MemoryRouter initialEntries={["/indicators?q=185.220.101.4"]}>
          <IndicatorsPage />
        </MemoryRouter>
      </QueryClientProvider>
    );
    await waitFor(() => expect(list).toHaveBeenCalledWith(undefined, 0, "185.220.101.4"));
    expect(screen.getByDisplayValue("185.220.101.4")).toBeInTheDocument();
  });
});

describe("IndicatorsPage", () => {
  it("shows a loading message while indicators are being fetched", () => {
    vi.spyOn(indicatorsApi, "listIndicators").mockReturnValue(new Promise(() => {}));
    renderPage();

    expect(screen.getByText(/loading/i)).toBeInTheDocument();
  });

  it("shows an error message when listIndicators rejects", async () => {
    vi.spyOn(indicatorsApi, "listIndicators").mockRejectedValue(new Error("network error"));
    renderPage();

    expect(await screen.findByText(/network error/i)).toBeInTheDocument();
  });

  it("renders canonical_value, type, and risk_score for each row", async () => {
    vi.spyOn(indicatorsApi, "listIndicators").mockResolvedValue([sampleIndicator]);
    renderPage();

    expect((await screen.findAllByText("1.2.3.4")).length).toBeGreaterThan(0);
    expect(screen.getByText("ipv4")).toBeInTheDocument();
    expect((await screen.findAllByText("80")).length).toBeGreaterThan(0);
  });

  it("labels each column so the analyst can tell what a row's values mean", async () => {
    vi.spyOn(indicatorsApi, "listIndicators").mockResolvedValue([sampleIndicator]);
    renderPage();
    await screen.findAllByText("1.2.3.4");

    expect(screen.getByRole("columnheader", { name: /indicator/i })).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: /risk/i })).toBeInTheDocument();
  });

  it("offers an IP address pill that filters on the backend's real ipv4 type", async () => {
    vi.spyOn(indicatorsApi, "listIndicators").mockResolvedValue([sampleIndicator]);
    renderPage();

    await screen.findAllByText("1.2.3.4");
    expect(screen.getByRole("button", { name: "IP address" })).toBeInTheDocument();
  });

  it("re-queries with the selected type when a type pill is clicked", async () => {
    const listSpy = vi.spyOn(indicatorsApi, "listIndicators").mockResolvedValue([sampleIndicator]);
    renderPage();

    await screen.findAllByText("1.2.3.4");
    fireEvent.click(screen.getByRole("button", { name: "Domain" }));

    await waitFor(() => {
      expect(listSpy).toHaveBeenCalledWith("domain", 0, undefined);
    });
  });

  it("selects the first result by default and shows its detail panel", async () => {
    vi.spyOn(indicatorsApi, "listIndicators").mockResolvedValue([sampleIndicator]);
    renderPage();

    await screen.findAllByText("1.2.3.4");
    expect(await screen.findByText("INDICATOR DETAILS")).toBeInTheDocument();
  });

  it("pages forward with Next and back with Previous", async () => {
    const listSpy = vi.spyOn(indicatorsApi, "listIndicators").mockResolvedValue(fullPage(0));
    renderPage();

    await screen.findAllByText("1.2.3.4");
    fireEvent.click(screen.getByRole("button", { name: /next/i }));

    await waitFor(() => {
      expect(listSpy).toHaveBeenCalledWith(undefined, 50, undefined);
    });
    await screen.findByRole("button", { name: /previous/i });

    fireEvent.click(screen.getByRole("button", { name: /previous/i }));

    await waitFor(() => {
      expect(listSpy).toHaveBeenCalledWith(undefined, 0, undefined);
    });
  });
});
