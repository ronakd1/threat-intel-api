import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Layout } from "./Layout";
import * as client from "../api/client";
import * as AuthContext from "../auth/AuthContext";

function renderLayout() {
  const queryClient = new QueryClient();
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>
        <Routes>
          <Route element={<Layout />}>
            <Route path="/" element={<div>content</div>} />
          </Route>
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>
  );
}

describe("Layout", () => {
  it("shows the current username and role, and hides the Alerts link for a viewer", async () => {
    vi.spyOn(client, "apiFetch").mockResolvedValue({ id: 1, username: "alice", role: "viewer" });
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: "tok", login: vi.fn(), logout: vi.fn() });

    renderLayout();

    expect(await screen.findByText("alice")).toBeInTheDocument();
    expect(screen.getByText("viewer")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /alerts/i })).not.toBeInTheDocument();
  });

  it("shows the Alerts link for an analyst", async () => {
    vi.spyOn(client, "apiFetch").mockResolvedValue({ id: 1, username: "bob", role: "analyst" });
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: "tok", login: vi.fn(), logout: vi.fn() });

    renderLayout();

    expect(await screen.findByRole("link", { name: /alerts/i })).toBeInTheDocument();
  });
});
