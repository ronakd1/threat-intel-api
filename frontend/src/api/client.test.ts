import { describe, it, expect, vi, beforeEach } from "vitest";
import { apiFetch } from "./client";

describe("apiFetch", () => {
  beforeEach(() => {
    localStorage.clear();
    vi.restoreAllMocks();
  });

  it("includes the Authorization header when a token is stored", async () => {
    localStorage.setItem("tip_token", "abc123");
    const mockFetch = vi.fn().mockResolvedValue({ ok: true, status: 200, json: async () => ({ hello: "world" }) });
    vi.stubGlobal("fetch", mockFetch);

    await apiFetch("/indicators");

    expect(mockFetch).toHaveBeenCalledWith(
      expect.stringContaining("/indicators"),
      expect.objectContaining({ headers: expect.objectContaining({ Authorization: "Bearer abc123" }) })
    );
  });

  it("throws with the status and detail on a non-2xx response", async () => {
    const mockFetch = vi.fn().mockResolvedValue({ ok: false, status: 403, json: async () => ({ detail: "insufficient role" }) });
    vi.stubGlobal("fetch", mockFetch);

    await expect(apiFetch("/alerts")).rejects.toThrow("insufficient role");
  });

  it("clears the stored token and redirects to /login on a 401 (expired/invalid JWT)", async () => {
    localStorage.setItem("tip_token", "expired-token");
    const mockFetch = vi.fn().mockResolvedValue({ ok: false, status: 401, json: async () => ({ detail: "expired token" }) });
    vi.stubGlobal("fetch", mockFetch);
    delete (window as any).location;
    (window as any).location = { href: "" };

    await expect(apiFetch("/alerts")).rejects.toThrow();

    expect(localStorage.getItem("tip_token")).toBeNull();
    expect(window.location.href).toBe("/login");
  });
});
