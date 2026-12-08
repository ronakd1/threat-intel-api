import { Link, useLocation, useNavigate } from "react-router-dom"
import { useQuery } from "@tanstack/react-query"
import { LayoutGrid, ShieldCheck, AlertTriangle, List, Globe, Layers, Plug, Settings } from "lucide-react"
import { getMe } from "../api/auth"
import { listIncidents } from "../api/incidents"
import { getConfig } from "../api/config"
import { getStats } from "../api/stats"
import { LIVE_REFETCH_MS } from "../lib/live"
import { useAuth } from "../auth/AuthContext"

type NavItemProps = {
  to: string
  icon: React.ReactNode
  label: string
  count?: number
  active: boolean
}

function NavItem({ to, icon, label, count, active }: NavItemProps) {
  return (
    <Link
      to={to}
      className={`flex items-center gap-[11px] h-[42px] pl-3 pr-[10px] rounded-[7px] text-[12px] transition-colors ${
        active ? "bg-[#235443] text-white font-medium" : "text-[#b6c8bf] hover:bg-[#17342c]"
      }`}
    >
      <span className="shrink-0">{icon}</span>
      <span className="flex-1">{label}</span>
      {count != null && <span className="text-[10px] font-medium text-[#9fb7ad]">{count}</span>}
    </Link>
  )
}

export function Sidebar() {
  const { logout } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const { data } = useQuery({ queryKey: ["me"], queryFn: getMe })
  const canSeeSecOps = data !== undefined && data.role !== "viewer"
  const { data: config } = useQuery({ queryKey: ["config"], queryFn: getConfig, staleTime: Infinity })
  const { data: incidents } = useQuery({ queryKey: ["incidents"], queryFn: () => listIncidents(), refetchInterval: LIVE_REFETCH_MS, enabled: canSeeSecOps })
  const { data: stats } = useQuery({ queryKey: ["stats"], queryFn: getStats, refetchInterval: LIVE_REFETCH_MS })

  const openIncidents = (incidents ?? []).filter((i) => i.status !== "resolved").length

  function handleLogout() {
    logout()
    navigate("/login")
  }

  const path = location.pathname
  const intelligenceActive = path.startsWith("/intelligence") || path.startsWith("/indicators")

  return (
    <nav className="w-[216px] flex-shrink-0 sticky top-0 h-screen overflow-y-auto bg-[#102a25] flex flex-col gap-[26px] px-[18px] pt-[30px] pb-6">
      <div className="flex items-center gap-2">
        <span className="font-semibold text-[30px] text-white">relay</span>
        <span className="text-[#51c4a0] text-[20px]">/</span>
      </div>

      <div className="bg-[#1a3830] rounded-[8px] px-3 pt-[9px] pb-2.5">
        <div className="text-[#f0f6f3] text-[12px] font-medium">{config?.org_name ?? " "}</div>
        <div className="text-[#a1b8af] text-[11px]">{config ? (config.simulated ? "Simulated environment" : "Production") : " "}</div>
      </div>

      <div className="flex flex-col gap-[5px]">
        <NavItem to="/home" icon={<LayoutGrid size={17} />} label="Overview" active={path.startsWith("/home")} />

        <div className="text-[#78998d] text-[9px] font-semibold tracking-wide pt-1">SECURITY OPERATIONS</div>
        {canSeeSecOps && (
          <>
            <NavItem to="/alerts" icon={<ShieldCheck size={17} />} label="Incidents" count={openIncidents} active={path.startsWith("/alerts")} />
            <NavItem to="/findings" icon={<AlertTriangle size={17} />} label="Alerts" count={stats?.open_findings_count ?? undefined} active={path.startsWith("/findings")} />
            <NavItem to="/events" icon={<List size={17} />} label="Events" active={path.startsWith("/events")} />
          </>
        )}

        <div className="text-[#78998d] text-[9px] font-semibold tracking-wide pt-1">THREAT INTELLIGENCE</div>
        <NavItem to="/intelligence" icon={<Globe size={17} />} label="Intelligence" active={intelligenceActive} />
        <NavItem to="/detect" icon={<Layers size={17} />} label="Detection rules" active={path.startsWith("/detect")} />
        <NavItem to="/sources" icon={<Plug size={17} />} label="Sources & connectors" active={path.startsWith("/sources")} />
      </div>

      <div className="flex-1" />

      <div className="flex flex-col gap-4">
        <Link to="/sources" className="flex items-center gap-[10px] text-[#b6c8bf] text-[12px] hover:text-white">
          <Settings size={18} />
          Settings
        </Link>

        {config?.simulated && (
          <div className="pt-4 flex flex-col gap-1 text-[9px]">
            <div className="text-[#85b6a0] font-semibold">SIMULATED DATA</div>
            <div className="text-[#90a99e]">No live credentials connected.</div>
          </div>
        )}

        <div className="flex items-center justify-between border-t border-[#1a3830] pt-3 text-[11px] text-[#b6c8bf]">
          <div>
            <div className="text-white">{data?.username}</div>
            <div className="text-[#78998d] capitalize">{data?.role}</div>
          </div>
          <button aria-label="logout" onClick={handleLogout} className="border border-[#2a4a40] rounded px-2 py-1 hover:bg-[#17342c]">
            Logout
          </button>
        </div>
      </div>
    </nav>
  )
}
