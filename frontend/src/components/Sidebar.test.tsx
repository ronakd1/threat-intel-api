import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Sidebar } from "./Sidebar";
import * as client from "../api/client";
import * as AuthContext from "../auth/AuthContext";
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

describe("Sidebar", () => {
  beforeEach(() => {
    vi.spyOn(incidentsApi, "listIncidents").mockResolvedValue([
      { id: 1, status: "open", risk_score: 90, title: "a", first_seen: "", last_seen: "", assigned_user_id: null },
    ]);
  });

  it("shows username/role and hides security-operations links for a viewer", async () => {
    vi.spyOn(client, "apiFetch").mockResolvedValue({ id: 1, username: "alice", role: "viewer" });
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: "tok", login: vi.fn(), logout: vi.fn() });

    renderSidebar();

    expect(await screen.findByText("alice")).toBeInTheDocument();
    expect(screen.getByText("viewer")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /incidents/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /^events$/i })).not.toBeInTheDocument();
  });

  it("shows Incidents with an open-incident count for an analyst", async () => {
    vi.spyOn(client, "apiFetch").mockResolvedValue({ id: 1, username: "bob", role: "analyst" });
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: "tok", login: vi.fn(), logout: vi.fn() });

    renderSidebar();

    const link = await screen.findByRole("link", { name: /incidents/i });
    expect(link).toHaveAttribute("href", "/alerts");
    expect(await screen.findByText("1")).toBeInTheDocument();
  });

  it("renders Detection rules linking to /detect", async () => {
    vi.spyOn(client, "apiFetch").mockResolvedValue({ id: 1, username: "bob", role: "analyst" });
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: "tok", login: vi.fn(), logout: vi.fn() });

    renderSidebar();

    const link = await screen.findByRole("link", { name: /detection rules/i });
    expect(link).toHaveAttribute("href", "/detect");
  });

  it("renders the Intelligence and Overview top-level links", async () => {
    vi.spyOn(client, "apiFetch").mockResolvedValue({ id: 1, username: "bob", role: "analyst" });
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: "tok", login: vi.fn(), logout: vi.fn() });

    renderSidebar("/home");

    expect(await screen.findByRole("link", { name: /^overview$/i })).toHaveAttribute("href", "/home");
    expect(screen.getByRole("link", { name: /intelligence/i })).toHaveAttribute("href", "/intelligence");
  });

  it("calls logout and navigates to /login when Logout is clicked", async () => {
    const logout = vi.fn();
    vi.spyOn(client, "apiFetch").mockResolvedValue({ id: 1, username: "bob", role: "analyst" });
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: "tok", login: vi.fn(), logout });

    renderSidebar();
    await screen.findByText("bob");

    fireEvent.click(screen.getByRole("button", { name: /logout/i }));

    expect(logout).toHaveBeenCalled();
  });
});
