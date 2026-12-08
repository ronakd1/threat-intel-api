import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AlertsPage } from "./AlertsPage";
import * as findingsApi from "../api/findings";
import * as eventsApi from "../api/events";
import type { FindingOut } from "../api/findings";
import type { EventOut } from "../api/events";

function evidence(id: number): EventOut {
  return {
    id, source: "ad", category: "authentication", action: "logon", outcome: "failure", identity_id: 19, device_id: null,
    hostname: "ws-007", src_ip: "10.10.20.15", dst_ip: null, severity: "high", finding_id: 1, event_time: "2026-12-08T13:59:00Z",
  };
}

function finding(id: number, extra: Partial<FindingOut> = {}): FindingOut {
  return {
    id, rule_id: "AUTH-001", rule_version: 1, severity: "high", identity_id: null, device_id: null,
    src_ip: "10.10.20.15", hostname: "ws-007", evidence_event_ids: [1], explanation: "5 failed logons",
    occurred_at: "2026-12-08T14:00:00Z", status: "open", assigned_user_id: null, rule_title: "Repeated failed logons",
    ...extra,
  };
}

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

describe("AlertsPage", () => {
  beforeEach(() => vi.restoreAllMocks());

  it("lists open findings and resolves one", async () => {
    const list = vi.spyOn(findingsApi, "listFindings").mockResolvedValue([finding(1), finding(2, { hostname: "lt-003" })]);
    const update = vi.spyOn(findingsApi, "updateFinding").mockResolvedValue(finding(1, { status: "resolved" }));
    renderPage();

    expect(await screen.findByText("lt-003")).toBeInTheDocument();
    expect(list).toHaveBeenCalledWith({ status: ["open", "acknowledged"], unlinked: false, limit: 50, offset: 0 });
    expect(screen.getAllByText("Repeated failed logons")).toHaveLength(2);

    const row = screen.getByText("ws-007").closest("tr") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: "Resolve" }));
    await waitFor(() => expect(update).toHaveBeenCalledWith(1, { status: "resolved" }));
  });

  it("status filter requests chosen statuses", async () => {
    const list = vi.spyOn(findingsApi, "listFindings").mockResolvedValue([]);
    renderPage();
    await screen.findByText("No alerts match this filter.");

    fireEvent.change(screen.getByLabelText("Status"), { target: { value: "false_positive" } });
    await waitFor(() => expect(list).toHaveBeenLastCalledWith({ status: ["false_positive"], unlinked: false, limit: 50, offset: 0 }));
  });

  it("pages forward by 50", async () => {
    const list = vi.spyOn(findingsApi, "listFindings").mockResolvedValue(Array.from({ length: 50 }, (_, i) => finding(i + 1)));
    renderPage();
    await screen.findAllByText("ws-007");
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    await waitFor(() => expect(list).toHaveBeenLastCalledWith({ status: ["open", "acknowledged"], unlinked: false, limit: 50, offset: 50 }));
  });

  it("opens an alert's full details: who, incident link, evidence and its raw log", async () => {
    vi.spyOn(findingsApi, "listFindings").mockResolvedValue([
      finding(1, { identity_id: 19, username: "mary.smith", incident_id: 8, evidence_event_ids: [101, 102] }),
    ]);
    const list = vi.spyOn(eventsApi, "listEvents").mockResolvedValue([evidence(101)]);
    vi.spyOn(eventsApi, "getEvent").mockResolvedValue({
      ...evidence(101), attributes: { TargetUserName: "mary.smith" },
      raw: { source: "ad", event_type: "4625", payload: { EventID: 4625 } },
    });
    renderPage();

    fireEvent.click(await screen.findByRole("button", { name: /details/i }));

    const detail = await screen.findByTestId("alert-detail");
    expect(within(detail).getByText("5 failed logons")).toBeInTheDocument();
    expect(within(detail).getByText("mary.smith")).toBeInTheDocument();
    expect(within(detail).getByRole("link", { name: "INC-0008" })).toHaveAttribute("href", "/alerts?incident=8");
    expect(list).toHaveBeenCalledWith({ ids: [101, 102] });
    // 102 was pruned by retention
    expect(await within(detail).findByText(/no longer retained/i)).toBeInTheDocument();

    fireEvent.click(within(detail).getByText("ad · logon"));
    expect(await within(detail).findByTestId("raw-log")).toHaveTextContent("4625");
  });

  it("names the user instead of an identity number", async () => {
    vi.spyOn(findingsApi, "listFindings").mockResolvedValue([finding(1, { hostname: null, src_ip: null, identity_id: 19, username: "mary.smith" })]);
    renderPage();
    expect(await screen.findByText("mary.smith")).toBeInTheDocument();
    expect(screen.queryByText("identity #19")).toBeNull();
  });

  it("reopens a resolved alert", async () => {
    vi.spyOn(findingsApi, "listFindings").mockResolvedValue([finding(1, { status: "resolved" })]);
    const update = vi.spyOn(findingsApi, "updateFinding").mockResolvedValue(finding(1));
    renderPage();
    const row = (await screen.findByText("ws-007")).closest("tr") as HTMLElement;
    expect(within(row).queryByRole("button", { name: "Acknowledge" })).toBeNull();
    fireEvent.click(within(row).getByRole("button", { name: "Reopen" }));
    await waitFor(() => expect(update).toHaveBeenCalledWith(1, { status: "open" }));
  });

  it("offers no reopen on an open alert", async () => {
    vi.spyOn(findingsApi, "listFindings").mockResolvedValue([finding(1)]);
    renderPage();
    const row = (await screen.findByText("ws-007")).closest("tr") as HTMLElement;
    expect(within(row).queryByRole("button", { name: "Reopen" })).toBeNull();
  });

  it("hides acknowledge on an acknowledged finding", async () => {
    vi.spyOn(findingsApi, "listFindings").mockResolvedValue([finding(1, { status: "acknowledged" })]);
    renderPage();
    const row = (await screen.findByText("ws-007")).closest("tr") as HTMLElement;
    expect(within(row).queryByRole("button", { name: "Acknowledge" })).toBeNull();
    expect(within(row).getByRole("button", { name: "False positive" })).toBeInTheDocument();
  });
});
