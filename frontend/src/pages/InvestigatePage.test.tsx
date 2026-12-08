import { describe, it, expect, vi, beforeEach } from "vitest"
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react"
import { MemoryRouter } from "react-router-dom"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { InvestigatePage } from "./InvestigatePage"
import * as incidentsApi from "../api/incidents"
import * as usersApi from "../api/users"
import * as eventsApi from "../api/events"
import * as findingsApi from "../api/findings"

function renderPage() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>
        <InvestigatePage />
      </MemoryRouter>
    </QueryClientProvider>
  )
}

const openIncident = {
  id: 1, status: "open", risk_score: null, severity: "high", title: "Successful logon following a failed-logon burst",
  first_seen: "2026-01-07T08:27:00Z", last_seen: "2026-01-07T08:27:00Z", assigned_user_id: null,
}

const linkedFindings = [
  { id: 10, rule_id: "AUTH-001", rule_version: 1, severity: "medium", identity_id: 1, device_id: null, src_ip: null, hostname: null, evidence_event_ids: [1, 2], explanation: "5 failures", occurred_at: "2026-01-07T08:26:58Z", status: "open" as const, assigned_user_id: null, rule_title: "Failed logon burst" },
  { id: 11, rule_id: "AUTH-002", rule_version: 1, severity: "high", identity_id: 1, device_id: null, src_ip: null, hostname: null, evidence_event_ids: [1, 2, 3], explanation: "success after burst", occurred_at: "2026-01-07T08:27:00Z", status: "open" as const, assigned_user_id: null, rule_title: "Logon after burst" },
]

const unlinkedFinding = {
  id: 20, rule_id: "AUTH-003", rule_version: 1, severity: "medium", identity_id: null, device_id: null, src_ip: "203.0.113.5", hostname: null, evidence_event_ids: [5], explanation: "spray", occurred_at: "2026-01-08T00:00:00Z", status: "open" as const, assigned_user_id: null, rule_title: "Password spray",
}

const sampleUsers = [{ id: 1, username: "alice", role: "analyst" }]

function mockDefaults() {
  vi.spyOn(incidentsApi, "listIncidents").mockResolvedValue([openIncident])
  vi.spyOn(findingsApi, "listFindings").mockResolvedValue([unlinkedFinding])
  vi.spyOn(incidentsApi, "getIncident").mockResolvedValue({ incident: openIncident, findings: linkedFindings })
  vi.spyOn(usersApi, "listUsers").mockResolvedValue(sampleUsers)
  vi.spyOn(eventsApi, "listEvents").mockResolvedValue([])
}

describe("InvestigatePage", () => {
  beforeEach(() => vi.restoreAllMocks())

  it("requests evidence by ids", async () => {
    mockDefaults()
    const events = vi.spyOn(eventsApi, "listEvents").mockResolvedValue([])
    renderPage()
    fireEvent.click(await screen.findByText(/successful logon following a failed-logon burst/i))
    await waitFor(() => expect(events).toHaveBeenCalledWith({ ids: [1, 2, 3] }))
  })

  it("shows evidence as no longer retained when events are missing", async () => {
    mockDefaults()
    vi.spyOn(eventsApi, "listEvents").mockResolvedValue([
      { id: 2, source: "ad", category: "authentication", action: "logon", outcome: "failure", identity_id: 1, device_id: null, hostname: "ws-001", src_ip: null, dst_ip: null, severity: "high", finding_id: 10, event_time: "2026-01-07T08:26:00Z" },
    ])
    renderPage()
    fireEvent.click(await screen.findByText(/successful logon following a failed-logon burst/i))
    expect(await screen.findAllByText("Event no longer retained (7-day retention)")).toHaveLength(2)
    expect(screen.getAllByText("ws-001").length).toBeGreaterThan(0)
  })

  it("has no Notes tab", async () => {
    mockDefaults()
    renderPage()
    fireEvent.click(await screen.findByText(/successful logon following a failed-logon burst/i))
    await screen.findByText(/5 failures/i)
    expect(screen.queryByText(/activity & notes/i)).toBeNull()
  })

  it("asks only for unlinked findings still to triage", async () => {
    mockDefaults()
    renderPage()
    await screen.findByText(/spray/i)
    expect(findingsApi.listFindings).toHaveBeenCalledWith({ status: ["open", "acknowledged"], unlinked: true, limit: 20 })
  })

  it("opens the incident named in the URL", async () => {
    mockDefaults()
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={queryClient}>
        <MemoryRouter initialEntries={["/alerts?incident=1"]}>
          <InvestigatePage />
        </MemoryRouter>
      </QueryClientProvider>
    )
    expect(await screen.findByText(/success after burst/i)).toBeInTheDocument()
  })

  it("renders both incidents and unlinked findings in the list", async () => {
    mockDefaults()
    renderPage()

    expect(await screen.findByText(/successful logon following a failed-logon burst/i)).toBeInTheDocument()
    expect(await screen.findByText(/spray/i)).toBeInTheDocument()
  })

  it("badges an incident with the severity of its worst alert, not the never-set risk score", async () => {
    mockDefaults()
    renderPage()

    const card = (await screen.findByText(/successful logon following a failed-logon burst/i)).closest("button")!
    expect(within(card).getByText("High")).toBeInTheDocument()
  })

  it("clicking an incident populates the detail pane with its linked findings", async () => {
    mockDefaults()
    renderPage()

    fireEvent.click(await screen.findByText(/successful logon following a failed-logon burst/i))

    expect(await screen.findByText(/5 failures/i)).toBeInTheDocument()
    expect(await screen.findByText(/success after burst/i)).toBeInTheDocument()
  })

  it("clicking Close Incident calls updateIncident with status resolved", async () => {
    mockDefaults()
    const updateSpy = vi.spyOn(incidentsApi, "updateIncident").mockResolvedValue({ ...openIncident, status: "resolved" })
    renderPage()

    fireEvent.click(await screen.findByText(/successful logon following a failed-logon burst/i))
    fireEvent.click(await screen.findByText(/resolve incident/i))

    await waitFor(() => expect(updateSpy).toHaveBeenCalledWith(1, { status: "resolved" }))
  })

  it("clicking Assign Analyst calls updateIncident with the selected user id", async () => {
    mockDefaults()
    const updateSpy = vi.spyOn(incidentsApi, "updateIncident").mockResolvedValue({ ...openIncident, assigned_user_id: 1 })
    renderPage()

    fireEvent.click(await screen.findByText(/successful logon following a failed-logon burst/i))
    fireEvent.change(await screen.findByLabelText(/assign/i), { target: { value: "1" } })
    fireEvent.click(screen.getByText(/^assign analyst$/i))

    await waitFor(() => expect(updateSpy).toHaveBeenCalledWith(1, { assigned_user_id: 1 }))
  })

  it("shows an inline error and does not silently succeed when Close Incident fails", async () => {
    mockDefaults()
    vi.spyOn(incidentsApi, "updateIncident").mockRejectedValue(new Error("insufficient role"))
    renderPage()

    fireEvent.click(await screen.findByText(/successful logon following a failed-logon burst/i))
    fireEvent.click(await screen.findByText(/resolve incident/i))

    expect(await screen.findByText(/insufficient role/i)).toBeInTheDocument()
  })

  it("never renders a Run Playbook button anywhere on the page", async () => {
    mockDefaults()
    renderPage()

    fireEvent.click(await screen.findByText(/successful logon following a failed-logon burst/i))
    await screen.findByText(/5 failures/i)

    expect(screen.queryByText(/run playbook/i)).not.toBeInTheDocument()
  })
})
