import { useLocation } from "react-router-dom"
import { useQuery } from "@tanstack/react-query"
import { Search, Bell } from "lucide-react"
import { getMe } from "../api/auth"

const BREADCRUMBS: { prefix: string; label: string }[] = [
  { prefix: "/home", label: "Overview" },
  { prefix: "/alerts", label: "Security operations" },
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

export function Topbar() {
  const location = useLocation()
  const { data } = useQuery({ queryKey: ["me"], queryFn: getMe })
  const crumb = breadcrumbFor(location.pathname)

  return (
    <div className="h-[72px] bg-white border-b border-[#e1e8e4] flex items-center justify-between px-8">
      <div className="flex items-center gap-[10px] text-[12px]">
        <span className="text-[#6b7c77]">Workspace</span>
        <span className="text-[#c7d3cb]">&rsaquo;</span>
        <span className="text-[#142925] font-medium">{crumb}</span>
      </div>

      <div className="flex items-center gap-5">
        <div className="bg-[#f4f7f5] h-[34px] w-[245px] rounded-[6px] flex items-center gap-[9px] pl-3 text-[#6b7c77]">
          <Search size={15} />
          <span className="text-[11px] flex-1">Search platform&hellip;</span>
          <span className="text-[10px] pr-3">&#8984; K</span>
        </div>
        <Bell size={18} className="text-[#6b7c77]" />
        <div className="text-right leading-tight">
          <div className="text-[11px] font-medium text-[#142925]">{data?.username ?? "—"}</div>
          <div className="text-[9px] text-[#6b7c77] capitalize">{data?.role ?? ""}</div>
        </div>
      </div>
    </div>
  )
}
