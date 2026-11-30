import { Link, Outlet, useNavigate } from "react-router-dom"
import { useQuery } from "@tanstack/react-query"
import { getMe } from "../api/auth"
import { useAuth } from "../auth/AuthContext"

export function Layout() {
  const { logout } = useAuth()
  const navigate = useNavigate()
  const { data } = useQuery({ queryKey: ["me"], queryFn: getMe })

  function handleLogout() {
    logout()
    navigate("/login")
  }

  return (
    <div>
      <nav className="flex items-center gap-4 border-b px-6 py-3">
        {data?.role !== "viewer" && <Link className="underline" to="/alerts">Alerts</Link>}
        <Link className="underline" to="/indicators">Indicators</Link>
        <Link className="underline" to="/sources">Sources</Link>
        <span className="ml-auto">{data?.username}</span>
        <span className="text-gray-500">{data?.role}</span>
        <button className="border rounded px-2 py-1" onClick={handleLogout}>Logout</button>
      </nav>
      <Outlet />
    </div>
  )
}
