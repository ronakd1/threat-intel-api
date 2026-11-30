import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { LoginPage } from "./LoginPage";
import * as AuthContext from "../auth/AuthContext";

describe("LoginPage", () => {
  it("calls login with the entered username and password on submit", async () => {
    const login = vi.fn().mockResolvedValue(undefined);
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: null, login, logout: vi.fn() });

    render(<MemoryRouter><LoginPage /></MemoryRouter>);

    fireEvent.change(screen.getByLabelText(/username/i), { target: { value: "alice" } });
    fireEvent.change(screen.getByLabelText(/password/i), { target: { value: "secret" } });
    fireEvent.click(screen.getByRole("button", { name: /log in/i }));

    await waitFor(() => expect(login).toHaveBeenCalledWith("alice", "secret"));
  });

  it("shows the error message when login is rejected", async () => {
    const login = vi.fn().mockRejectedValue(new Error("invalid username or password"));
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: null, login, logout: vi.fn() });

    render(<MemoryRouter><LoginPage /></MemoryRouter>);

    fireEvent.change(screen.getByLabelText(/username/i), { target: { value: "alice" } });
    fireEvent.change(screen.getByLabelText(/password/i), { target: { value: "wrong" } });
    fireEvent.click(screen.getByRole("button", { name: /log in/i }));

    expect(await screen.findByText("invalid username or password")).toBeInTheDocument();
  });

  it("navigates to the index route on success, letting it pick the role-appropriate page", async () => {
    const login = vi.fn().mockResolvedValue(undefined);
    vi.spyOn(AuthContext, "useAuth").mockReturnValue({ token: null, login, logout: vi.fn() });

    render(
      <MemoryRouter initialEntries={["/login"]}>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/" element={<p>index route</p>} />
        </Routes>
      </MemoryRouter>
    );

    fireEvent.change(screen.getByLabelText(/username/i), { target: { value: "alice" } });
    fireEvent.change(screen.getByLabelText(/password/i), { target: { value: "secret" } });
    fireEvent.click(screen.getByRole("button", { name: /log in/i }));

    expect(await screen.findByText("index route")).toBeInTheDocument();
  });
});
