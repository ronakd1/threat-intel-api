import { useEffect, useRef, useState } from "react"
import { useLocation, useNavigate } from "react-router-dom"
import { useQuery } from "@tanstack/react-query"
import { Search, Bell } from "lucide-react"
import { getMe } from "../api/auth"
import { listIncidents } from "../api/incidents"
import { detectIndicatorType } from "../lib/detectIndicatorType"
import { LIVE_REFETCH_MS } from "../lib/live"

const SEEN_KEY = "relay_incidents_seen_at"

const BREADCRUMBS: { prefix: string; label: string }[] = [
  { prefix: "/home", label: "Overview" },
  { prefix: "/alerts", label: "Security operations" },
  { prefix: "/findings", label: "Security operations" },
  { prefix: "/events", label: "Security operations" },
  { prefix: "/indicators", label: "Intelligence" },
  { prefix: "/intelligence", label: "Intelligence" },
  { prefix: "/detect", label: "Detection rules" },
  { prefix: "/sources", label: "Sources & connectors" },
]

function breadcrumbFor(pathname: string): string {
  const match = BREADCRUMBS.find((b) => pathname.startsWith(b.prefix))
  return match?.label ?? "Overview"
}

// a bare word like lt-007 or ws-001 is an internal host, not a domain indicator
function searchTarget(value: string) {
  const type = detectIndicatorType(value)
  const isIndicator = type !== "domain" || value.includes(".")
  return `${isIndicator ? "/indicators" : "/events"}?q=${encodeURIComponent(value)}`
}

export function Topbar() {
  const location = useLocation()
  const navigate = useNavigate()
  const inputRef = useRef<HTMLInputElement>(null)
  const [query, setQuery] = useState("")
  const [seenAt, setSeenAt] = useState(() => localStorage.getItem(SEEN_KEY))
  const { data } = useQuery({ queryKey: ["me"], queryFn: getMe })
  const canSeeIncidents = data !== undefined && data.role !== "viewer"
  const { data: incidents } = useQuery({
    queryKey: ["incidents"],
    queryFn: () => listIncidents(),
    refetchInterval: LIVE_REFETCH_MS,
    enabled: canSeeIncidents,
  })
  const crumb = breadcrumbFor(location.pathname)

  const seenMs = seenAt ? Date.parse(seenAt) : 0
  const newIncidents = (incidents ?? []).filter((i) => i.status !== "resolved" && Date.parse(i.first_seen) > seenMs).length

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault()
        inputRef.current?.focus()
      }
    }
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  }, [])

  function submitSearch() {
    const value = query.trim()
    if (!value) return
    navigate(searchTarget(value))
    setQuery("")
    inputRef.current?.blur()
  }

  function openBell() {
    const now = new Date().toISOString()
    localStorage.setItem(SEEN_KEY, now)
    setSeenAt(now)
    navigate("/alerts")
  }

  const bellLabel = newIncidents === 0 ? "No new incidents" : `${newIncidents} new incident${newIncidents === 1 ? "" : "s"}`

  return (
    <div className="h-[72px] bg-white border-b border-[#e1e8e4] flex items-center justify-between px-8">
      <div className="flex items-center gap-[10px] text-[12px]">
        <span className="text-[#6b7c77]">Workspace</span>
        <span className="text-[#c7d3cb]">&rsaquo;</span>
        <span className="text-[#142925] font-medium">{crumb}</span>
      </div>

      <div className="flex items-center gap-5">
        <label className="bg-[#f4f7f5] h-[34px] w-[245px] rounded-[6px] flex items-center gap-[9px] pl-3 text-[#6b7c77] focus-within:ring-1 focus-within:ring-[#75ad90]">
          <Search size={15} />
          <input
            ref={inputRef}
            type="search"
            aria-label="Search platform"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") submitSearch()
              if (e.key === "Escape") inputRef.current?.blur()
            }}
            placeholder="IP, domain, hash, host or user…"
            className="bg-transparent text-[11px] flex-1 min-w-0 outline-none text-[#142925] placeholder:text-[#6b7c77]"
          />
          <span className="text-[10px] pr-3">&#8984; K</span>
        </label>
        {canSeeIncidents && (
          <button type="button" aria-label={bellLabel} title={bellLabel} onClick={openBell} className="relative text-[#6b7c77] hover:text-[#142925]">
            <Bell size={18} />
            {newIncidents > 0 && (
              <span className="absolute -top-1.5 -right-2 min-w-[16px] h-[16px] rounded-full bg-[#ae4e2b] text-white text-[9px] font-semibold flex items-center justify-center px-1">
                {newIncidents > 99 ? "99+" : newIncidents}
              </span>
            )}
          </button>
        )}
        <div className="text-right leading-tight">
          <div className="text-[11px] font-medium text-[#142925]">{data?.username ?? "—"}</div>
          <div className="text-[9px] text-[#6b7c77] capitalize">{data?.role ?? ""}</div>
        </div>
      </div>
    </div>
  )
}
