import { Link, useLocation, useNavigate } from "react-router-dom"
import { useQuery } from "@tanstack/react-query"
import { Home, Radio, Satellite, Search } from "lucide-react"
import { getMe } from "../api/auth"
import { useAuth } from "../auth/AuthContext"
import { useTheme } from "../theme/ThemeContext"

export function Sidebar() {
  const { logout } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const { theme, toggleTheme } = useTheme()
  const { data } = useQuery({ queryKey: ["me"], queryFn: getMe })

  function handleLogout() {
    logout()
    navigate("/login")
  }

  const investigateActive = location.pathname.startsWith("/alerts") || location.pathname.startsWith("/events")
  const intelligenceActive = location.pathname.startsWith("/intelligence") || location.pathname.startsWith("/indicators")

  return (
    <nav className="w-48 flex-shrink-0 sticky top-0 h-screen overflow-y-auto bg-slate-800 text-slate-300 flex flex-col gap-1 px-2 py-4">
      <div className="text-slate-50 font-semibold text-sm mb-4 px-2">ThreatLens</div>

      <Link to="/home" className="flex items-center gap-2 px-2 py-2 rounded hover:bg-slate-700">
        <Home size={16} /> Home
      </Link>

      <Link to="/intelligence" className="flex items-center gap-2 px-2 py-2 rounded hover:bg-slate-700">
        <Radio size={16} /> Intelligence
      </Link>

      {intelligenceActive && (
        <div className="flex flex-col ml-6">
          <Link to="/indicators" className="px-2 py-1 text-slate-400">
            Indicators
          </Link>
        </div>
      )}

      <Link to="/detect" className="flex items-center gap-2 px-2 py-2 rounded hover:bg-slate-700">
        <Satellite size={16} /> Detect
      </Link>

      <Link to="/alerts" className="flex items-center gap-2 px-2 py-2 rounded hover:bg-slate-700">
        <Search size={16} /> Investigate
      </Link>

      {investigateActive && data?.role !== "viewer" && (
        <div className="flex flex-col ml-6">
          <Link to="/alerts" className="px-2 py-1 text-slate-100">
            Incidents
          </Link>
          <Link to="/events" className="px-2 py-1 text-slate-400">
            Logs
          </Link>
        </div>
      )}

      <div className="flex-1" />

      <div className="flex items-center justify-between border-t border-slate-700 pt-3 px-2">
        <span className="capitalize">{theme}</span>
        <button aria-label="toggle theme" onClick={toggleTheme} className="border border-slate-600 rounded px-2 py-1">
          Theme
        </button>
      </div>

      <div className="px-2 pt-2">
        <div>{data?.username}</div>
        <div className="text-slate-500">{data?.role}</div>
      </div>

      <button onClick={handleLogout} className="border border-slate-600 rounded px-2 py-1 mx-2 mt-2">
        Logout
      </button>
    </nav>
  )
}
