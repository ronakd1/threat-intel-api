import { describe, it, expect, vi } from "vitest"
import { render, screen, fireEvent, waitFor } from "@testing-library/react"
import { MemoryRouter } from "react-router-dom"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { InvestigatePage } from "./InvestigatePage"
import * as incidentsApi from "../api/incidents"
import * as usersApi from "../api/users"
import * as eventsApi from "../api/events"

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
  id: 1, status: "open", risk_score: null, title: "Successful logon following a failed-logon burst",
  first_seen: "2026-01-07T08:27:00Z", last_seen: "2026-01-07T08:27:00Z", assigned_user_id: null,
}

const linkedFindings = [
  { id: 10, rule_id: "AUTH-001", rule_version: 1, severity: "medium", identity_id: 1, device_id: null, src_ip: null, hostname: null, evidence_event_ids: [1, 2], explanation: "5 failures", occurred_at: "2026-01-07T08:26:58Z" },
  { id: 11, rule_id: "AUTH-002", rule_version: 1, severity: "high", identity_id: 1, device_id: null, src_ip: null, hostname: null, evidence_event_ids: [1, 2, 3], explanation: "success after burst", occurred_at: "2026-01-07T08:27:00Z" },
]

const unlinkedFinding = {
  id: 20, rule_id: "AUTH-003", rule_version: 1, severity: "medium", identity_id: null, device_id: null, src_ip: "203.0.113.5", hostname: null, evidence_event_ids: [5], explanation: "spray", occurred_at: "2026-01-08T00:00:00Z",
}

const sampleUsers = [{ id: 1, username: "alice", role: "analyst" }]

function mockDefaults() {
  vi.spyOn(incidentsApi, "listIncidents").mockResolvedValue([openIncident])
  vi.spyOn(incidentsApi, "listUnlinkedFindings").mockResolvedValue([unlinkedFinding])
  vi.spyOn(incidentsApi, "getIncident").mockResolvedValue({ incident: openIncident, findings: linkedFindings })
  vi.spyOn(usersApi, "listUsers").mockResolvedValue(sampleUsers)
  vi.spyOn(eventsApi, "listEvents").mockResolvedValue([])
}

describe("InvestigatePage", () => {
  it("renders both incidents and unlinked findings in the list", async () => {
    mockDefaults()
    renderPage()

    expect(await screen.findByText(/successful logon following a failed-logon burst/i)).toBeInTheDocument()
    expect(await screen.findByText(/spray/i)).toBeInTheDocument()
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
