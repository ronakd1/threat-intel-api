import { useState } from "react"
import { useNavigate } from "react-router-dom"
import { useAuth } from "../auth/AuthContext"

export function LoginPage() {
  const { login } = useAuth()
  const navigate = useNavigate()
  const [username, setUsername] = useState("")
  const [password, setPassword] = useState("")
  const [error, setError] = useState<string | null>(null)

  async function handleSubmit(event: React.FormEvent) {
    event.preventDefault()
    setError(null)
    try {
      await login(username, password)
      navigate("/")
    } catch (err) {
      setError(err instanceof Error ? err.message : "login failed")
    }
  }

  return (
    <form onSubmit={handleSubmit} className="max-w-xs mx-auto mt-24 p-6 border rounded dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100">
      <h1 className="text-xl font-semibold mb-4">Log in</h1>

      <label htmlFor="username" className="block mb-1">Username</label>
      <input
        id="username"
        className="block w-full border rounded px-2 py-1 mb-3 dark:bg-slate-950 dark:border-slate-700"
        value={username}
        onChange={(e) => setUsername(e.target.value)}
      />

      <label htmlFor="password" className="block mb-1">Password</label>
      <input
        id="password"
        type="password"
        className="block w-full border rounded px-2 py-1 mb-3 dark:bg-slate-950 dark:border-slate-700"
        value={password}
        onChange={(e) => setPassword(e.target.value)}
      />

      <button type="submit" className="border rounded px-3 py-1 dark:border-slate-700">Log in</button>

      {error && <p className="text-red-600 mt-2">{error}</p>}
    </form>
  )
}
