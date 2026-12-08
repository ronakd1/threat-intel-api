import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, within, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { QueryClientProvider, QueryClient } from "@tanstack/react-query";
import { HomePage } from "./HomePage";
import * as statsApi from "../api/stats";
import * as incidentsApi from "../api/incidents";
import * as rulesApi from "../api/rules";
import * as connectorsApi from "../api/connectors";
import * as authApi from "../api/auth";
import * as indicatorsApi from "../api/indicators";
import type { ConnectorOut, ConnectorsOut } from "../api/connectors";
import type { IngestionOut } from "../api/stats";

const NOW = new Date("2026-12-08T15:00:30Z");

function connector(source: string, name: string, extra: Partial<ConnectorOut> = {}): ConnectorOut {
  return {
    source, name, enabled: true, health: "healthy", consecutive_failures: 0, lag_seconds: 20,
    last_polled_at: "2026-12-08T15:00:20Z", last_success_at: "2026-12-08T15:00:20Z", last_event_at: "2026-12-08T15:00:00Z",
    ...extra,
  };
}

const CONNECTORS: ConnectorsOut = {
  overall: "healthy",
  connectors: [
    connector("ad", "Active Directory"),
    connector("defender", "Windows Defender"),
    connector("meraki", "Cisco Meraki"),
    connector("meraki_syslog", "Cisco Meraki syslog", { health: "degraded", consecutive_failures: 3 }),
  ],
};

function ingestion(hours: 24 | 168, perHour = 10): IngestionOut {
  const end = Date.parse("2026-12-08T15:00:00Z");
  return {
    hours,
    total: hours * perHour,
    last_event_at: "2026-12-08T15:00:00Z",
    buckets: Array.from({ length: hours }, (_, i) => ({
      hour: new Date(end - (hours - 1 - i) * 3_600_000).toISOString(),
      counts: { ad: perHour, defender: 0, meraki: 0, meraki_syslog: 0 },
    })),
  };
}

function mockApis({ role = "admin", overall = "healthy" as ConnectorsOut["overall"] } = {}) {
  vi.spyOn(statsApi, "getStats").mockResolvedValue({ indicators_count: 2775, sources_count: 5, open_alerts_count: 18, open_findings_count: 7 });
  vi.spyOn(statsApi, "getIngestion").mockImplementation(async (hours) => ingestion(hours));
  vi.spyOn(incidentsApi, "listIncidents").mockResolvedValue([]);
  vi.spyOn(rulesApi, "listRules").mockResolvedValue([]);
  vi.spyOn(authApi, "getMe").mockResolvedValue({ id: 1, username: "u", role });
  vi.spyOn(indicatorsApi, "getCoverage").mockResolvedValue({ countries: {}, ip_indicators: 0, geolocated: 0 });
  vi.spyOn(connectorsApi, "listConnectors").mockResolvedValue({ ...CONNECTORS, overall });
}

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
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(NOW);
  });

  it("renders connector rows from the API", async () => {
    mockApis();
    renderPage();
    expect(await screen.findByText("Cisco Meraki syslog")).toBeInTheDocument();
    expect(screen.getAllByText("Receiving · last output 10s ago")).toHaveLength(3);
    expect(screen.getByText("Degraded · 3 failures")).toBeInTheDocument();
  });

  it("admin toggle calls setConnectorEnabled(false)", async () => {
    mockApis();
    const toggle = vi.spyOn(connectorsApi, "setConnectorEnabled").mockResolvedValue(connector("ad", "Active Directory", { enabled: false }));
    renderPage();
    const sw = await screen.findByRole("switch", { name: "Active Directory" });
    await waitFor(() => expect(sw).toBeEnabled());
    fireEvent.click(sw);
    await waitFor(() => expect(toggle).toHaveBeenCalledWith("ad", false));
  });

  it("analyst sees disabled switches", async () => {
    mockApis({ role: "analyst" });
    renderPage();
    await screen.findByText("Cisco Meraki syslog");
    const switches = await screen.findAllByRole("switch");
    expect(switches).toHaveLength(4);
    switches.forEach((sw) => expect(sw).toBeDisabled());
  });

  it("shows Degraded badge when overall is degraded", async () => {
    mockApis({ overall: "degraded" });
    renderPage();
    const panel = (await screen.findByText("Event ingestion")).closest("section") as HTMLElement;
    expect(await within(panel).findByText("Degraded")).toBeInTheDocument();
  });

  it("ingestion total and bar count follow hours=168", async () => {
    mockApis();
    renderPage();
    const panel = (await screen.findByText("Event ingestion")).closest("section") as HTMLElement;
    expect(await within(panel).findByText("240")).toBeInTheDocument();
    expect(within(panel).getAllByTestId("ingestion-bar")).toHaveLength(24);

    fireEvent.change(screen.getByLabelText("Time range"), { target: { value: "168" } });
    expect(await within(panel).findByText("1,680")).toBeInTheDocument();
    expect(within(panel).getAllByTestId("ingestion-bar")).toHaveLength(168);
    expect(screen.getByText("168h · all connectors")).toBeInTheDocument();
  });

  it("alerts to triage uses open_findings_count", async () => {
    mockApis();
    renderPage();
    expect(await screen.findByText("7")).toBeInTheDocument();
    expect(screen.queryByText("18")).toBeNull();
  });

  it("no illustrative text", async () => {
    mockApis();
    renderPage();
    await screen.findByText("Cisco Meraki syslog");
    expect(screen.queryByText(/illustrative/i)).toBeNull();
  });

  it("counts enabled rules from the rules API", async () => {
    mockApis();
    const rule = { rule_id: "R", title: "t", severity: "low", enabled: true } as unknown as rulesApi.RuleOut;
    vi.spyOn(rulesApi, "listRules").mockResolvedValue([rule, rule, { ...rule, enabled: false }]);
    renderPage();
    expect(await screen.findByText("2 rules enabled")).toBeInTheDocument();
  });

  // the api never sets risk_score on incidents; severity comes from the worst linked alert
  it("counts open incidents and high priority", async () => {
    mockApis();
    vi.spyOn(incidentsApi, "listIncidents").mockResolvedValue([
      { id: 43, status: "open", risk_score: null, severity: "medium", title: "Medium one", first_seen: "2026-12-08T00:00:00Z", last_seen: "2026-12-08T09:10:00Z", assigned_user_id: null },
      { id: 42, status: "investigating", risk_score: null, severity: "high", title: "Repeated sign-in failures", first_seen: "2026-12-08T00:00:00Z", last_seen: "2026-12-08T09:14:00Z", assigned_user_id: null },
      { id: 41, status: "resolved", risk_score: null, severity: "high", title: "Old incident", first_seen: "2026-12-08T00:00:00Z", last_seen: "2026-12-08T09:14:00Z", assigned_user_id: null },
    ]);
    renderPage();
    expect(await screen.findByText("1 high priority")).toBeInTheDocument();
    const titles = screen.getAllByText(/Repeated sign-in failures|Medium one/).map((el) => el.textContent);
    expect(titles).toEqual(["Repeated sign-in failures", "Medium one"]);
  });
});
