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
      <nav>
        <Link to="/alerts">Alerts</Link>
        <Link to="/indicators">Indicators</Link>
        <Link to="/sources">Sources</Link>
        {data?.role === "admin" && <Link to="/audit-logs">Audit Logs</Link>}
        <span>{data?.username}</span>
        <span>{data?.role}</span>
        <button onClick={handleLogout}>Logout</button>
      </nav>
      <Outlet />
    </div>
  )
}
