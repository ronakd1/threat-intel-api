import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AlertDetailPage } from "./AlertDetailPage";
import * as alertsApi from "../api/alerts";
import * as usersApi from "../api/users";
import * as authApi from "../api/auth";

function renderPage() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={["/alerts/5"]}>
        <Routes>
          <Route path="/alerts/:id" element={<AlertDetailPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>
  );
}

const sampleAlert = {
  id: 5, match_id: 1, event_id: 10, indicator_id: 20,
  severity: "Critical", status: "open", assigned_user_id: null,
  created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z",
};

const sampleUsers = [
  { id: 1, username: "alice", role: "analyst" },
  { id: 2, username: "bob", role: "admin" },
];

const sampleAuditLog = [
  { id: 1, actor_id: 1, action: "status_changed", resource_type: "alert", resource_id: 5, occurred_at: "2026-01-01T00:00:00Z", details: null },
];

function mockHappyPath(role = "analyst") {
  vi.spyOn(alertsApi, "getAlert").mockResolvedValue(sampleAlert);
  vi.spyOn(alertsApi, "getAlertAuditLog").mockResolvedValue(sampleAuditLog);
  vi.spyOn(usersApi, "listUsers").mockResolvedValue(sampleUsers);
  vi.spyOn(authApi, "getMe").mockResolvedValue({ id: 1, username: "alice", role });
}

describe("AlertDetailPage", () => {
  it("renders the alert's fields and a link to its indicator", async () => {
    mockHappyPath();
    renderPage();

    expect(await screen.findByText("Critical")).toBeInTheDocument();
    const link = screen.getByRole("link", { name: /indicator/i });
    expect(link).toHaveAttribute("href", "/indicators/20");
  });

  it("submits only the status when the status select changes", async () => {
    mockHappyPath();
    const patchSpy = vi.spyOn(alertsApi, "patchAlert").mockResolvedValue(sampleAlert);
    renderPage();

    const statusSelect = await screen.findByLabelText(/status/i);
    fireEvent.change(statusSelect, { target: { value: "resolved" } });

    await waitFor(() => {
      expect(patchSpy).toHaveBeenCalledWith(5, { status: "resolved" });
    });
  });

  it("submits only the assignee when the assignee select changes", async () => {
    mockHappyPath();
    const patchSpy = vi.spyOn(alertsApi, "patchAlert").mockResolvedValue(sampleAlert);
    renderPage();

    const assigneeSelect = await screen.findByLabelText(/assign/i);
    fireEvent.change(assigneeSelect, { target: { value: "2" } });

    await waitFor(() => {
      expect(patchSpy).toHaveBeenCalledWith(5, { assigned_user_id: 2 });
    });
  });

  it("shows a not authorized message when getAlert rejects with a 403", async () => {
    vi.spyOn(alertsApi, "getAlert").mockRejectedValue(new Error("insufficient role"));
    vi.spyOn(alertsApi, "getAlertAuditLog").mockResolvedValue([]);
    vi.spyOn(usersApi, "listUsers").mockResolvedValue([]);
    vi.spyOn(authApi, "getMe").mockResolvedValue({ id: 1, username: "alice", role: "viewer" });
    renderPage();

    expect(await screen.findByText(/not authorized/i)).toBeInTheDocument();
  });
});
