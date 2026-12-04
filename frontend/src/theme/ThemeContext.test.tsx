import { describe, it, expect, beforeEach } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { ThemeProvider, useTheme } from "./ThemeContext";

function Probe() {
  const { theme, toggleTheme } = useTheme();
  return (
    <div>
      <span>{theme}</span>
      <button onClick={toggleTheme}>toggle</button>
    </div>
  );
}

function renderProbe() {
  return render(
    <ThemeProvider>
      <Probe />
    </ThemeProvider>
  );
}

describe("ThemeContext", () => {
  beforeEach(() => {
    localStorage.clear();
  });

  it("defaults to dark when nothing is stored", () => {
    renderProbe();
    expect(screen.getByText("dark")).toBeInTheDocument();
  });

  it("toggles and persists the new value to localStorage", () => {
    renderProbe();
    fireEvent.click(screen.getByRole("button", { name: /toggle/i }));

    expect(screen.getByText("vanilla")).toBeInTheDocument();
    expect(localStorage.getItem("tip_theme")).toBe("vanilla");
  });

  it("defaults to dark when the stored value is corrupt", () => {
    localStorage.setItem("tip_theme", "not-a-theme");
    renderProbe();
    expect(screen.getByText("dark")).toBeInTheDocument();
  });
});
