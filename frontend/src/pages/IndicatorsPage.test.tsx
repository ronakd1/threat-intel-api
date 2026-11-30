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
  id: 1, type: "ip", canonical_value: "1.2.3.4", risk_score: 80,
  first_seen: "2026-01-01T00:00:00Z", last_seen: "2026-01-02T00:00:00Z",
};

function fullPage(offset: number) {
  return Array.from({ length: 50 }, (_, i) => ({ ...sampleIndicator, id: offset + i + 1 }));
}

describe("IndicatorsPage", () => {
  it("renders canonical_value, type, and risk_score for each row", async () => {
    vi.spyOn(indicatorsApi, "listIndicators").mockResolvedValue([sampleIndicator]);
    renderPage();

    expect(await screen.findByText("1.2.3.4")).toBeInTheDocument();
    expect(screen.getByText("ip")).toBeInTheDocument();
    expect(screen.getByText("80")).toBeInTheDocument();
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
