import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Layout } from "./Layout";
import * as client from "../api/client";
import * as AuthContext from "../auth/AuthContext";
import { ThemeProvider } from "../theme/ThemeContext";

describe("Layout", () => {
  it("renders the routed page content via Outlet", async () => {
    vi.spyOn(client, "apiFetch").mockResolvedValue({ id: 1, username: "alice", role: "analyst" });
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: "tok", login: vi.fn(), logout: vi.fn() });

    const queryClient = new QueryClient();
    render(
      <QueryClientProvider client={queryClient}>
        <ThemeProvider>
          <MemoryRouter>
            <Routes>
              <Route element={<Layout />}>
                <Route path="/" element={<div>page content</div>} />
              </Route>
            </Routes>
          </MemoryRouter>
        </ThemeProvider>
      </QueryClientProvider>
    );

    expect(await screen.findByText("page content")).toBeInTheDocument();
  });
});
