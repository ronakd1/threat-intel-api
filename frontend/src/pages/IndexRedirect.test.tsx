import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { IndexRedirect } from "./IndexRedirect";
import * as authApi from "../api/auth";

function renderAt(role: string) {
  vi.spyOn(authApi, "getMe").mockResolvedValue({ id: 1, username: "u", role });
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={["/"]}>
        <Routes>
          <Route path="/" element={<IndexRedirect />} />
          <Route path="/alerts" element={<p>alerts page</p>} />
          <Route path="/indicators" element={<p>indicators page</p>} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>
  );
}

describe("IndexRedirect", () => {
  it("sends an analyst to /alerts", async () => {
    renderAt("analyst");
    expect(await screen.findByText("alerts page")).toBeInTheDocument();
  });

  it("sends an admin to /alerts", async () => {
    renderAt("admin");
    expect(await screen.findByText("alerts page")).toBeInTheDocument();
  });

  it("sends a viewer to /indicators, since viewers can't load /alerts", async () => {
    renderAt("viewer");
    expect(await screen.findByText("indicators page")).toBeInTheDocument();
  });
});
