import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { QueryClientProvider, QueryClient } from "@tanstack/react-query";
import { HomePage } from "./HomePage";
import * as statsApi from "../api/stats";
import * as incidentsApi from "../api/incidents";
import * as rulesApi from "../api/rules";

function renderPage() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>
        <HomePage />
      </MemoryRouter>
    </QueryClientProvider>
  );
}

describe("HomePage", () => {
  it("renders the security overview heading and metric values", async () => {
    vi.spyOn(statsApi, "getStats").mockResolvedValue({ indicators_count: 2775, sources_count: 2, open_alerts_count: 18 });
    vi.spyOn(incidentsApi, "listIncidents").mockResolvedValue([
      { id: 42, status: "investigating", risk_score: 92, title: "Repeated sign-in failures", first_seen: "2026-01-01T00:00:00Z", last_seen: "2026-01-01T09:14:00Z", assigned_user_id: null },
      { id: 41, status: "resolved", risk_score: 55, title: "Old incident", first_seen: "2026-01-01T00:00:00Z", last_seen: "2026-01-01T09:14:00Z", assigned_user_id: null },
    ]);

    renderPage();

    expect(screen.getByText("Security overview")).toBeInTheDocument();
    expect(await screen.findByText("2,775")).toBeInTheDocument();
    expect(screen.getByText("18")).toBeInTheDocument();
    expect(await screen.findByText("1 high priority")).toBeInTheDocument();
    expect(screen.getByText("1")).toBeInTheDocument();
  });

  it("shows resolved incidents as not counted toward open incidents", async () => {
    vi.spyOn(statsApi, "getStats").mockResolvedValue({ indicators_count: 0, sources_count: 0, open_alerts_count: null });
    vi.spyOn(incidentsApi, "listIncidents").mockResolvedValue([
      { id: 1, status: "resolved", risk_score: 92, title: "Closed one", first_seen: "2026-01-01T00:00:00Z", last_seen: "2026-01-01T09:14:00Z", assigned_user_id: null },
    ]);

    renderPage();

    expect(await screen.findByText("Open incidents")).toBeInTheDocument();
    expect(screen.getByText("none high priority")).toBeInTheDocument();
    expect(screen.getByText("No open incidents.")).toBeInTheDocument();
  });

  it("lists the connectors panel with Active Directory enabled", async () => {
    vi.spyOn(statsApi, "getStats").mockResolvedValue({ indicators_count: 0, sources_count: 0, open_alerts_count: null });
    vi.spyOn(incidentsApi, "listIncidents").mockResolvedValue([]);

    renderPage();

    expect(await screen.findByText("Active Directory")).toBeInTheDocument();
    expect(screen.getByText("Windows Defender")).toBeInTheDocument();
    expect(screen.getByText("Cisco Meraki")).toBeInTheDocument();
    expect(screen.getByLabelText("Windows Defender enabled")).toBeInTheDocument();
    expect(screen.getByLabelText("Cisco Meraki enabled")).toBeInTheDocument();
  });

  it("counts enabled rules from the rules API instead of a fixed number", async () => {
    vi.spyOn(statsApi, "getStats").mockResolvedValue({ indicators_count: 0, sources_count: 0, open_alerts_count: null });
    vi.spyOn(incidentsApi, "listIncidents").mockResolvedValue([]);
    const rule = { rule_id: "R", title: "t", severity: "low", enabled: true } as unknown as rulesApi.RuleOut;
    vi.spyOn(rulesApi, "listRules").mockResolvedValue([rule, rule, { ...rule, enabled: false }]);

    renderPage();

    expect(await screen.findByText("2 rules enabled")).toBeInTheDocument();
    expect(screen.queryByText("20 rules enabled")).not.toBeInTheDocument();
  });
});
