import { describe, it, expect, vi, beforeEach } from "vitest";
import { renderHook, act } from "@testing-library/react";
import { AuthProvider, useAuth } from "./AuthContext";

describe("useAuth", () => {
  beforeEach(() => localStorage.clear());

  it("stores the token on successful login", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({
      ok: true, status: 200, json: async () => ({ access_token: "tok123", token_type: "bearer" }),
    }));
    const { result } = renderHook(() => useAuth(), { wrapper: AuthProvider });

    await act(async () => { await result.current.login("alice", "pw"); });

    expect(localStorage.getItem("tip_token")).toBe("tok123");
    expect(result.current.token).toBe("tok123");
  });

  it("clears the token on logout", () => {
    localStorage.setItem("tip_token", "tok123");
    const { result } = renderHook(() => useAuth(), { wrapper: AuthProvider });

    act(() => { result.current.logout(); });

    expect(localStorage.getItem("tip_token")).toBeNull();
    expect(result.current.token).toBeNull();
  });
});
