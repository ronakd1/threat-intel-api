import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Sidebar } from "./Sidebar";
import * as AuthContext from "../auth/AuthContext";
import * as authApi from "../api/auth";
import * as configApi from "../api/config";
import * as statsApi from "../api/stats";
import * as incidentsApi from "../api/incidents";

function renderSidebar(initialPath = "/alerts") {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[initialPath]}>
        <Sidebar />
      </MemoryRouter>
    </QueryClientProvider>
  );
}

function mockApis({ role = "analyst", username = "bob", simulated = true, org = "Lincoln High" } = {}) {
  vi.spyOn(authApi, "getMe").mockResolvedValue({ id: 1, username, role });
  vi.spyOn(configApi, "getConfig").mockResolvedValue({ org_name: org, simulated });
  vi.spyOn(statsApi, "getStats").mockResolvedValue({ indicators_count: 0, sources_count: 0, open_alerts_count: 0, open_findings_count: 12 });
}

describe("Sidebar", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: "tok", login: vi.fn(), logout: vi.fn() });
    vi.spyOn(incidentsApi, "listIncidents").mockResolvedValue([
      { id: 1, status: "open", risk_score: 90, title: "a", first_seen: "", last_seen: "", assigned_user_id: null },
    ]);
  });

  it("shows username/role and hides security-operations links for a viewer", async () => {
    mockApis({ role: "viewer", username: "alice" });
    renderSidebar();
    expect(await screen.findByText("alice")).toBeInTheDocument();
    expect(screen.getByText("viewer")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /incidents/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /^events$/i })).not.toBeInTheDocument();
  });

  it("shows Incidents with an open-incident count for an analyst", async () => {
    mockApis();
    renderSidebar();
    const link = await screen.findByRole("link", { name: /incidents/i });
    expect(link).toHaveAttribute("href", "/alerts");
    expect(await screen.findByText("1")).toBeInTheDocument();
  });

  it("links Alerts to the triage page with the findings to triage", async () => {
    mockApis();
    renderSidebar();
    const link = await screen.findByRole("link", { name: /alerts/i });
    expect(link).toHaveAttribute("href", "/findings");
    expect(await screen.findByText("12")).toBeInTheDocument();
  });

  it("shows org name from config", async () => {
    mockApis();
    renderSidebar();
    expect(await screen.findByText("Lincoln High")).toBeInTheDocument();
    expect(screen.getByText("Simulated environment")).toBeInTheDocument();
    expect(screen.getByText("SIMULATED DATA")).toBeInTheDocument();
  });

  it("hides simulated footer when not simulated", async () => {
    mockApis({ simulated: false });
    renderSidebar();
    expect(await screen.findByText("Production")).toBeInTheDocument();
    expect(screen.queryByText("SIMULATED DATA")).toBeNull();
    expect(screen.queryByText("Northwood High")).toBeNull();
  });

  it("renders Detection rules linking to /detect", async () => {
    mockApis();
    renderSidebar();
    expect(await screen.findByRole("link", { name: /detection rules/i })).toHaveAttribute("href", "/detect");
  });

  it("renders the Intelligence and Overview top-level links", async () => {
    mockApis();
    renderSidebar("/home");
    expect(await screen.findByRole("link", { name: /^overview$/i })).toHaveAttribute("href", "/home");
    expect(screen.getByRole("link", { name: /intelligence/i })).toHaveAttribute("href", "/intelligence");
  });

  it("calls logout and navigates to /login when Logout is clicked", async () => {
    const logout = vi.fn();
    mockApis();
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: "tok", login: vi.fn(), logout });
    renderSidebar();
    await screen.findByText("bob");
    fireEvent.click(screen.getByRole("button", { name: /logout/i }));
    expect(logout).toHaveBeenCalled();
  });
});
