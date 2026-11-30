import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AlertsPage } from "./AlertsPage";
import * as alertsApi from "../api/alerts";

function renderPage() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>
        <AlertsPage />
      </MemoryRouter>
    </QueryClientProvider>
  );
}

const sampleAlert = {
  id: 1, match_id: 1, severity: "Critical", status: "open",
  assigned_user_id: null, created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z",
};

describe("AlertsPage", () => {
  it("renders an alert's severity and status", async () => {
    vi.spyOn(alertsApi, "listAlerts").mockResolvedValue([sampleAlert]);
    renderPage();
    expect(await screen.findByText("Critical")).toBeInTheDocument();
    expect(screen.getByText("open")).toBeInTheDocument();
  });

  it("shows a 'no alerts' message for an empty result", async () => {
    vi.spyOn(alertsApi, "listAlerts").mockResolvedValue([]);
    renderPage();
    expect(await screen.findByText(/no alerts/i)).toBeInTheDocument();
  });

  it("shows an error message when listAlerts rejects", async () => {
    vi.spyOn(alertsApi, "listAlerts").mockRejectedValue(new Error("network error"));
    renderPage();
    expect(await screen.findByText(/network error/i)).toBeInTheDocument();
  });
});
