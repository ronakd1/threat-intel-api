import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter, Routes, Route } from "react-router-dom";
import { ProtectedRoute } from "./ProtectedRoute";
import * as AuthContext from "./AuthContext";

describe("ProtectedRoute", () => {
  it("does not render its children when there is no token", () => {
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({
      token: null,
      login: vi.fn(),
      logout: vi.fn(),
    });

    render(
      <MemoryRouter initialEntries={["/alerts"]}>
        <Routes>
          <Route path="/login" element={<div>login page</div>} />
          <Route path="/alerts" element={<ProtectedRoute><div>secret</div></ProtectedRoute>} />
        </Routes>
      </MemoryRouter>
    );

    expect(screen.queryByText("secret")).not.toBeInTheDocument();
    expect(screen.getByText("login page")).toBeInTheDocument();
  });
});
