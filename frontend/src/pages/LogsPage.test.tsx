import { describe, it, expect, vi, beforeEach } from "vitest"
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react"
import { MemoryRouter } from "react-router-dom"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { LogsPage } from "./LogsPage"
import * as eventsApi from "../api/events"

function renderPage() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>
        <LogsPage />
      </MemoryRouter>
    </QueryClientProvider>
  )
}

const sampleEvents = [
  {
    id: 1, source: "ad", category: "authentication", action: "logon", outcome: "failure",
    identity_id: 1, device_id: null, hostname: "ws-001", src_ip: "203.0.113.5", dst_ip: null,
    severity: "high", finding_id: 42, event_time: "2026-01-07T08:26:58Z",
  },
  {
    id: 2, source: "ad", category: "authentication", action: "logon", outcome: "success",
    identity_id: 2, device_id: null, hostname: "ws-002", src_ip: "10.0.1.5", dst_ip: null,
    severity: "low", finding_id: null, event_time: "2026-01-07T08:27:21Z",
  },
]

function renderAt(path: string) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[path]}>
        <LogsPage />
      </MemoryRouter>
    </QueryClientProvider>
  )
}

describe("LogsPage live filters", () => {
  beforeEach(() => vi.restoreAllMocks())

  it("applies q from the URL", async () => {
    const listSpy = vi.spyOn(eventsApi, "listEvents").mockResolvedValue(sampleEvents)
    renderAt("/events?q=lt-007")
    await screen.findByRole("table")
    expect(listSpy).toHaveBeenCalledWith({ q: "lt-007", offset: 0 })
    expect(screen.getByText("lt-007")).toBeInTheDocument()
  })

  it("removing the q chip drops the filter", async () => {
    const listSpy = vi.spyOn(eventsApi, "listEvents").mockResolvedValue(sampleEvents)
    renderAt("/events?q=lt-007")
    await screen.findByRole("table")
    fireEvent.click(screen.getByRole("button", { name: "Clear search lt-007" }))
    await waitFor(() => expect(listSpy).toHaveBeenLastCalledWith({ offset: 0 }))
  })

  it("filters by connector stream", async () => {
    const listSpy = vi.spyOn(eventsApi, "listEvents").mockResolvedValue(sampleEvents)
    renderAt("/events")
    await screen.findByRole("table")
    fireEvent.change(screen.getByLabelText(/source/i), { target: { value: "meraki_syslog" } })
    await waitFor(() => expect(listSpy).toHaveBeenLastCalledWith({ source: "meraki_syslog", offset: 0 }))
  })
})

describe("LogsPage", () => {
  it("renders events with their outcome and a severity badge", async () => {
    vi.spyOn(eventsApi, "listEvents").mockResolvedValue(sampleEvents)
    renderPage()

    const table = await screen.findByRole("table")
    expect(within(table).getByText(/failure/i)).toBeInTheDocument()
    expect(within(table).getByText(/success/i)).toBeInTheDocument()
    expect(within(table).getByText(/^high$/i)).toBeInTheDocument()
    expect(within(table).getByText(/^low$/i)).toBeInTheDocument()
  })

  it("calls listEvents with the new severity value when the filter changes", async () => {
    const listSpy = vi.spyOn(eventsApi, "listEvents").mockResolvedValue(sampleEvents)
    renderPage()
    await screen.findByText(/failure/i)

    fireEvent.change(screen.getByLabelText(/severity/i), { target: { value: "high" } })

    await waitFor(() => expect(listSpy).toHaveBeenCalledWith({ severity: "high", offset: 0 }))
  })

  it("renders an Open in Investigate link only for events linked to a Finding", async () => {
    vi.spyOn(eventsApi, "listEvents").mockResolvedValue(sampleEvents)
    renderPage()
    await screen.findByText(/failure/i)

    const links = screen.getAllByText(/open in investigate/i)
    expect(links).toHaveLength(1)
  })

  it("requests the next page when Next is clicked", async () => {
    const fullPage = Array.from({ length: 50 }, (_, i) => ({ ...sampleEvents[0], id: i + 1 }))
    const listSpy = vi.spyOn(eventsApi, "listEvents").mockResolvedValue(fullPage)
    renderPage()
    await screen.findByRole("table")

    fireEvent.click(screen.getByText(/^next$/i))

    await waitFor(() => expect(listSpy).toHaveBeenLastCalledWith({ offset: 50 }))
  })

  it("disables Previous on the first page", async () => {
    vi.spyOn(eventsApi, "listEvents").mockResolvedValue(sampleEvents)
    renderPage()
    await screen.findByText(/failure/i)

    expect(screen.getByText(/^previous$/i)).toBeDisabled()
  })

  it("expands a row into the event detail with the raw syslog line shown verbatim", async () => {
    const line = "<134>1 1767268804.223456789 mx-edge firewall src=10.10.30.8 dst=8.8.8.8 mac=AA:BB:CC:DD:EE:08 protocol=udp sport=61001 dport=53 pattern: deny all"
    vi.spyOn(eventsApi, "listEvents").mockResolvedValue([{ ...sampleEvents[1], id: 7, source: "meraki", category: "network_connection", action: "connection", outcome: "denied" }])
    const getEvent = vi.spyOn(eventsApi, "getEvent").mockResolvedValue({
      ...sampleEvents[1], id: 7, source: "meraki", category: "network_connection", action: "connection", outcome: "denied",
      attributes: { dport: 53, dst_internal: false },
      raw: { source: "meraki", event_type: "firewall", payload: { syslog: line } },
    })
    renderPage()

    fireEvent.click(await screen.findByText("denied"))

    expect(await screen.findByText("Raw log")).toBeInTheDocument()
    expect(getEvent).toHaveBeenCalledWith(7)
    expect(screen.getByTestId("raw-log").textContent).toBe(line)
    expect(screen.getByText("dport")).toBeInTheDocument()
    expect(screen.getByText("dst_internal")).toBeInTheDocument()
  })

  it("pretty-prints a JSON raw payload", async () => {
    const payload = { eventType: "IDS Alert", blocked: true }
    vi.spyOn(eventsApi, "listEvents").mockResolvedValue([sampleEvents[0]])
    vi.spyOn(eventsApi, "getEvent").mockResolvedValue({ ...sampleEvents[0], attributes: {}, raw: { source: "meraki", event_type: "ids_alert", payload } })
    renderPage()

    fireEvent.click(await screen.findByText("failure"))

    await waitFor(() => expect(screen.getByTestId("raw-log").textContent).toBe(JSON.stringify(payload, null, 2)))
  })
})
