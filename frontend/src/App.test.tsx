import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import App from "./App";
import * as AuthContext from "./auth/AuthContext";
import * as authApi from "./api/auth";
import { ThemeProvider } from "./theme/ThemeContext";

function renderAt(path: string) {
  vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: "tok", login: vi.fn(), logout: vi.fn() });
  vi.spyOn(authApi, "getMe").mockResolvedValue({ id: 1, username: "alice", role: "analyst" });
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <ThemeProvider>
        <MemoryRouter initialEntries={[path]}>
          <App />
        </MemoryRouter>
      </ThemeProvider>
    </QueryClientProvider>
  );
}

describe("App", () => {
  it("shows a not-found message for an unmatched URL instead of a blank page", async () => {
    renderAt("/this-page-does-not-exist");
    expect(await screen.findByText(/page not found/i)).toBeInTheDocument();
  });
});
