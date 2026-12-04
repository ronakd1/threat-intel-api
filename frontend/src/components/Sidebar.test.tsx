import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Sidebar } from "./Sidebar";
import * as client from "../api/client";
import * as AuthContext from "../auth/AuthContext";
import { ThemeProvider } from "../theme/ThemeContext";

function renderSidebar(initialPath = "/alerts") {
  const queryClient = new QueryClient();
  return render(
    <QueryClientProvider client={queryClient}>
      <ThemeProvider>
        <MemoryRouter initialEntries={[initialPath]}>
          <Sidebar />
        </MemoryRouter>
      </ThemeProvider>
    </QueryClientProvider>
  );
}

describe("Sidebar", () => {
  beforeEach(() => {
    localStorage.clear();
  });

  it("shows username/role and hides the Incidents sub-item for a viewer", async () => {
    vi.spyOn(client, "apiFetch").mockResolvedValue({ id: 1, username: "alice", role: "viewer" });
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: "tok", login: vi.fn(), logout: vi.fn() });

    renderSidebar();

    expect(await screen.findByText("alice")).toBeInTheDocument();
    expect(screen.getByText("viewer")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /incidents/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /^logs$/i })).not.toBeInTheDocument();
  });

  it("shows the Incidents sub-item for an analyst", async () => {
    vi.spyOn(client, "apiFetch").mockResolvedValue({ id: 1, username: "bob", role: "analyst" });
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: "tok", login: vi.fn(), logout: vi.fn() });

    renderSidebar();

    expect(await screen.findByRole("link", { name: /incidents/i })).toBeInTheDocument();
  });

  it("labels the Investigate sub-link Incidents, not Alerts", async () => {
    vi.spyOn(client, "apiFetch").mockResolvedValue({ id: 1, username: "bob", role: "analyst" });
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: "tok", login: vi.fn(), logout: vi.fn() });

    renderSidebar();

    expect(await screen.findByRole("link", { name: /incidents/i })).toBeInTheDocument();
    expect(screen.queryByText(/^alerts$/i)).not.toBeInTheDocument();
  });

  it("renders Detect as a real, working link with no 'soon' badge", async () => {
    vi.spyOn(client, "apiFetch").mockResolvedValue({ id: 1, username: "bob", role: "analyst" });
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: "tok", login: vi.fn(), logout: vi.fn() });

    renderSidebar();

    const detectLink = await screen.findByRole("link", { name: /detect/i });
    expect(detectLink).toHaveAttribute("href", "/detect");
    expect(screen.queryByText(/soon/i)).not.toBeInTheDocument();
  });

  it("renders Indicators as a sub-link under Intelligence when on /indicators", async () => {
    vi.spyOn(client, "apiFetch").mockResolvedValue({ id: 1, username: "bob", role: "analyst" });
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: "tok", login: vi.fn(), logout: vi.fn() });

    renderSidebar("/indicators");

    expect(await screen.findByRole("link", { name: /indicators/i })).toBeInTheDocument();
  });

  it("shows Incidents and Logs under Investigate, not Indicators", async () => {
    vi.spyOn(client, "apiFetch").mockResolvedValue({ id: 1, username: "bob", role: "analyst" });
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: "tok", login: vi.fn(), logout: vi.fn() });

    renderSidebar("/alerts");

    expect(await screen.findByRole("link", { name: /incidents/i })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /^logs$/i })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /indicators/i })).not.toBeInTheDocument();
  });

  it("points the Investigate top-level link at /alerts", async () => {
    vi.spyOn(client, "apiFetch").mockResolvedValue({ id: 1, username: "bob", role: "analyst" });
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: "tok", login: vi.fn(), logout: vi.fn() });

    renderSidebar("/home");

    const investigateLink = await screen.findByRole("link", { name: /^investigate$/i });
    expect(investigateLink).toHaveAttribute("href", "/alerts");
  });

  it("calls toggleTheme when the theme toggle is clicked", async () => {
    vi.spyOn(client, "apiFetch").mockResolvedValue({ id: 1, username: "bob", role: "analyst" });
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: "tok", login: vi.fn(), logout: vi.fn() });

    renderSidebar();
    await screen.findByText("bob");

    const toggle = screen.getByRole("button", { name: /theme/i });
    expect(screen.getByText(/dark/i)).toBeInTheDocument();

    fireEvent.click(toggle);

    expect(screen.getByText(/vanilla/i)).toBeInTheDocument();
  });
});
