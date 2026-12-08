import { describe, it, expect, vi, beforeEach } from "vitest"
import { render, screen, fireEvent, waitFor } from "@testing-library/react"
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { Topbar } from "./Topbar"
import * as authApi from "../api/auth"
import * as incidentsApi from "../api/incidents"
import type { IncidentOut } from "../api/incidents"

function Where() {
  const location = useLocation()
  return <div data-testid="where">{location.pathname + location.search}</div>
}

function renderTopbar() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={["/home"]}>
        <Topbar />
        <Routes>
          <Route path="*" element={<Where />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>
  )
}

function incident(id: number, first_seen: string, status = "open"): IncidentOut {
  return { id, status, risk_score: 80, title: `inc ${id}`, first_seen, last_seen: first_seen, assigned_user_id: null }
}

describe("Topbar", () => {
  beforeEach(() => {
    vi.restoreAllMocks()
    localStorage.clear()
    vi.spyOn(authApi, "getMe").mockResolvedValue({ id: 1, username: "bob", role: "analyst" })
    vi.spyOn(incidentsApi, "listIncidents").mockResolvedValue([])
  })

  it("search with an IP navigates to indicators", async () => {
    renderTopbar()
    const input = screen.getByRole("searchbox", { name: "Search platform" })
    fireEvent.change(input, { target: { value: "185.220.101.4" } })
    fireEvent.keyDown(input, { key: "Enter" })
    expect(screen.getByTestId("where")).toHaveTextContent("/indicators?q=185.220.101.4")
  })

  it("search with a hostname navigates to events", async () => {
    renderTopbar()
    const input = screen.getByRole("searchbox", { name: "Search platform" })
    fireEvent.change(input, { target: { value: "lt-007" } })
    fireEvent.keyDown(input, { key: "Enter" })
    expect(screen.getByTestId("where")).toHaveTextContent("/events?q=lt-007")
  })

  it("ctrl+k focuses search", () => {
    renderTopbar()
    fireEvent.keyDown(window, { key: "k", ctrlKey: true })
    expect(screen.getByRole("searchbox", { name: "Search platform" })).toHaveFocus()
  })

  it("bell counts incidents newer than last seen", async () => {
    localStorage.setItem("relay_incidents_seen_at", "2026-12-08T10:00:00Z")
    vi.spyOn(incidentsApi, "listIncidents").mockResolvedValue([
      incident(1, "2026-12-08T09:00:00Z"),
      incident(2, "2026-12-08T11:00:00Z"),
      incident(3, "2026-12-08T12:00:00Z"),
      incident(4, "2026-12-08T12:30:00Z", "resolved"),
    ])
    renderTopbar()
    expect(await screen.findByRole("button", { name: "2 new incidents" })).toBeInTheDocument()
  })

  it("clicking bell clears the count", async () => {
    vi.spyOn(incidentsApi, "listIncidents").mockResolvedValue([incident(1, "2026-12-08T09:00:00Z")])
    renderTopbar()
    fireEvent.click(await screen.findByRole("button", { name: "1 new incident" }))
    expect(screen.getByTestId("where")).toHaveTextContent("/alerts")
    await waitFor(() => expect(screen.getByRole("button", { name: "No new incidents" })).toBeInTheDocument())
    expect(localStorage.getItem("relay_incidents_seen_at")).not.toBeNull()
  })
})
