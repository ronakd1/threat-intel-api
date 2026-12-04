import { createContext, useContext, useEffect, useState, type ReactNode } from "react"

type Theme = "vanilla" | "dark"

type ThemeContextValue = {
  theme: Theme
  toggleTheme: () => void
}

const ThemeContext = createContext<ThemeContextValue | undefined>(undefined)

function readStoredTheme(): Theme {
  const stored = localStorage.getItem("tip_theme")
  return stored === "vanilla" || stored === "dark" ? stored : "dark"
}

export function ThemeProvider({ children }: { children?: ReactNode }) {
  const [theme, setTheme] = useState<Theme>(readStoredTheme())

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme)
  }, [theme])

  function toggleTheme() {
    const next: Theme = theme === "dark" ? "vanilla" : "dark"
    localStorage.setItem("tip_theme", next)
    setTheme(next)
  }

  return <ThemeContext.Provider value={{ theme, toggleTheme }}>{children}</ThemeContext.Provider>
}

export function useTheme(): ThemeContextValue {
  const context = useContext(ThemeContext)
  if (!context) {
    throw new Error("useTheme must be used within a ThemeProvider")
  }
  return context
}
