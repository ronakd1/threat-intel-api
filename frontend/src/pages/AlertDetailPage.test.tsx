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

function errorWithStatus(status: number, message: string) {
  const err = new Error(message) as Error & { status: number };
  err.status = status;
  return err;
}

function mockHappyPath(role = "analyst") {
  vi.spyOn(alertsApi, "getAlert").mockResolvedValue(sampleAlert);
  vi.spyOn(alertsApi, "getAlertAuditLog").mockResolvedValue(sampleAuditLog);
  vi.spyOn(usersApi, "listUsers").mockResolvedValue(sampleUsers);
  vi.spyOn(authApi, "getMe").mockResolvedValue({ id: 1, username: "alice", role });
}

describe("AlertDetailPage", () => {
  it("shows a loading message while the alert is being fetched", () => {
    vi.spyOn(alertsApi, "getAlert").mockReturnValue(new Promise(() => {}));
    vi.spyOn(alertsApi, "getAlertAuditLog").mockResolvedValue([]);
    vi.spyOn(usersApi, "listUsers").mockResolvedValue([]);
    vi.spyOn(authApi, "getMe").mockResolvedValue({ id: 1, username: "alice", role: "analyst" });
    renderPage();

    expect(screen.getByText(/loading/i)).toBeInTheDocument();
  });

  it("shows an error message and refetches the audit log when a status change fails", async () => {
    mockHappyPath();
    const auditSpy = vi.spyOn(alertsApi, "getAlertAuditLog").mockResolvedValue(sampleAuditLog);
    vi.spyOn(alertsApi, "patchAlert").mockRejectedValue(new Error("update failed"));
    renderPage();

    const statusSelect = await screen.findByLabelText(/status/i);
    const callsBefore = auditSpy.mock.calls.length;
    fireEvent.change(statusSelect, { target: { value: "resolved" } });

    expect(await screen.findByText(/update failed/i)).toBeInTheDocument();
    expect(auditSpy.mock.calls.length).toBe(callsBefore);
  });

  it("refetches the audit log after a successful status change", async () => {
    mockHappyPath();
    const auditSpy = vi.spyOn(alertsApi, "getAlertAuditLog").mockResolvedValue(sampleAuditLog);
    vi.spyOn(alertsApi, "patchAlert").mockResolvedValue(sampleAlert);
    renderPage();

    const statusSelect = await screen.findByLabelText(/status/i);
    const callsBefore = auditSpy.mock.calls.length;
    fireEvent.change(statusSelect, { target: { value: "resolved" } });

    await waitFor(() => {
      expect(auditSpy.mock.calls.length).toBeGreaterThan(callsBefore);
    });
  });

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
    vi.spyOn(alertsApi, "getAlert").mockRejectedValue(errorWithStatus(403, "insufficient role"));
    vi.spyOn(alertsApi, "getAlertAuditLog").mockResolvedValue([]);
    vi.spyOn(usersApi, "listUsers").mockResolvedValue([]);
    vi.spyOn(authApi, "getMe").mockResolvedValue({ id: 1, username: "alice", role: "viewer" });
    renderPage();

    expect(await screen.findByText(/not authorized/i)).toBeInTheDocument();
  });

  it("shows a not-found message, not 'not authorized', when getAlert rejects with a 404", async () => {
    vi.spyOn(alertsApi, "getAlert").mockRejectedValue(errorWithStatus(404, "alert not found"));
    vi.spyOn(alertsApi, "getAlertAuditLog").mockResolvedValue([]);
    vi.spyOn(usersApi, "listUsers").mockResolvedValue([]);
    vi.spyOn(authApi, "getMe").mockResolvedValue({ id: 1, username: "alice", role: "analyst" });
    renderPage();

    expect(await screen.findByText(/not found/i)).toBeInTheDocument();
    expect(screen.queryByText(/not authorized/i)).not.toBeInTheDocument();
  });

  it("shows a generic error message, not 'not authorized', when getAlert rejects with a 500", async () => {
    vi.spyOn(alertsApi, "getAlert").mockRejectedValue(errorWithStatus(500, "internal server error"));
    vi.spyOn(alertsApi, "getAlertAuditLog").mockResolvedValue([]);
    vi.spyOn(usersApi, "listUsers").mockResolvedValue([]);
    vi.spyOn(authApi, "getMe").mockResolvedValue({ id: 1, username: "alice", role: "analyst" });
    renderPage();

    expect(await screen.findByText(/internal server error/i)).toBeInTheDocument();
    expect(screen.queryByText(/not authorized/i)).not.toBeInTheDocument();
  });
});
