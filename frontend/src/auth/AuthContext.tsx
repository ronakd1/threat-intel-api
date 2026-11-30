import { createContext, useContext, useState, type ReactNode } from "react"
import { apiFetch } from "../api/client"

type AuthContextValue = {
  token: string | null
  login: (username: string, password: string) => Promise<void>
  logout: () => void
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined)

export function AuthProvider({ children }: { children?: ReactNode }) {
  const [token, setToken] = useState<string | null>(localStorage.getItem("tip_token"))

  async function login(username: string, password: string) {
    const body = await apiFetch<{ access_token: string }>("/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    })
    localStorage.setItem("tip_token", body.access_token)
    setToken(body.access_token)
  }

  function logout() {
    localStorage.removeItem("tip_token")
    setToken(null)
  }

  return <AuthContext.Provider value={{ token, login, logout }}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext)
  if (!context) {
    throw new Error("useAuth must be used within an AuthProvider")
  }
  return context
}
