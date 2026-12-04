import { describe, it, expect, vi } from "vitest";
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

    expect(await screen.findByText("1.2.3.4")).toBeInTheDocument();
    expect(screen.getByText("ipv4")).toBeInTheDocument();
    expect(screen.getByText("80")).toBeInTheDocument();
  });

  it("labels each column so the analyst can tell what a row's values mean", async () => {
    vi.spyOn(indicatorsApi, "listIndicators").mockResolvedValue([sampleIndicator]);
    renderPage();
    await screen.findByText("1.2.3.4");

    expect(screen.getByRole("columnheader", { name: /value/i })).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: /type/i })).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: /risk/i })).toBeInTheDocument();
  });

  it("offers ipv4 as a type filter option, matching the backend's real indicator type", async () => {
    vi.spyOn(indicatorsApi, "listIndicators").mockResolvedValue([sampleIndicator]);
    renderPage();

    await screen.findByText("1.2.3.4");
    expect(screen.getByRole("option", { name: /ipv4/i })).toHaveValue("ipv4");
  });

  it("re-queries with the selected type when the type filter changes", async () => {
    const listSpy = vi.spyOn(indicatorsApi, "listIndicators").mockResolvedValue([sampleIndicator]);
    renderPage();

    await screen.findByText("1.2.3.4");
    fireEvent.change(screen.getByLabelText(/type/i), { target: { value: "domain" } });

    await waitFor(() => {
      expect(listSpy).toHaveBeenCalledWith("domain", 0);
    });
  });

  it("pages forward with Next and back with Previous", async () => {
    const listSpy = vi.spyOn(indicatorsApi, "listIndicators").mockResolvedValue(fullPage(0));
    renderPage();

    await screen.findAllByText("1.2.3.4");
    fireEvent.click(screen.getByRole("button", { name: /next/i }));

    await waitFor(() => {
      expect(listSpy).toHaveBeenCalledWith(undefined, 50);
    });

    fireEvent.click(screen.getByRole("button", { name: /previous/i }));

    await waitFor(() => {
      expect(listSpy).toHaveBeenCalledWith(undefined, 0);
    });
  });
});
