import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { Link } from "react-router-dom"
import { getIngestion, getStats } from "../api/stats"
import { listIncidents } from "../api/incidents"
import { listRules } from "../api/rules"
import { listConnectors } from "../api/connectors"
import { getMe } from "../api/auth"
import { getCoverage } from "../api/indicators"
import { CoverageMap } from "../components/CoverageMap"
import { LEVEL_COLOR } from "../lib/coverageLevels"
import { ConnectorList } from "../components/ConnectorList"
import { IngestionPanel } from "../components/IngestionPanel"
import { severityBadge, normalizeSeverity, SEVERITY_RANK } from "../lib/severity"
import { LIVE_REFETCH_MS } from "../lib/live"
import { useNow } from "../lib/relativeTime"

function MetricCard({ label, value, sub, subClass, to }: { label: string; value: string; sub: string; subClass: string; to?: string }) {
  const body = (
    <>
      <div className="flex items-center justify-between text-[#6b7c77]">
        <span className="text-[11px] font-medium">{label}</span>
        {to && <span className="text-[13px]">&#8599;</span>}
      </div>
      <div className="flex items-center justify-between">
        <span className="text-[28px] font-semibold text-[#142925]">{value}</span>
        <span className={`text-[10px] font-medium ${subClass}`}>{sub}</span>
      </div>
    </>
  )
  const className = "bg-white border border-[#e1e8e4] rounded-[10px] p-5 flex flex-col gap-1.5 flex-1"
  return to ? <Link to={to} className={`${className} hover:border-[#acceb8]`}>{body}</Link> : <div className={className}>{body}</div>
}

export function HomePage() {
  const [hours, setHours] = useState<24 | 168>(24)
  const now = useNow()
  const live = { refetchInterval: LIVE_REFETCH_MS }
  const { data: me } = useQuery({ queryKey: ["me"], queryFn: getMe })
  const { data: stats } = useQuery({ queryKey: ["stats"], queryFn: getStats, ...live })
  const { data: incidents } = useQuery({ queryKey: ["incidents"], queryFn: () => listIncidents(), ...live })
  const { data: rules } = useQuery({ queryKey: ["rules"], queryFn: () => listRules() })
  const { data: ingestion } = useQuery({ queryKey: ["ingestion", hours], queryFn: () => getIngestion(hours), ...live })
  const { data: connectors } = useQuery({ queryKey: ["connectors"], queryFn: listConnectors, ...live })
  const { data: coverage } = useQuery({ queryKey: ["coverage"], queryFn: getCoverage, refetchInterval: 5 * 60_000 })

  const active = (incidents ?? []).filter((i) => i.status !== "resolved")
  const highPriority = active.filter((i) => normalizeSeverity(i.severity) === "high").length
  // most severe first; the api already orders by last activity, and sort is stable
  const topIncidents = [...active].sort((a, b) => SEVERITY_RANK[normalizeSeverity(b.severity)] - SEVERITY_RANK[normalizeSeverity(a.severity)]).slice(0, 4)

  return (
    <div className="px-8 py-[26px] min-h-screen bg-[#f4f7f5]">
      <div className="flex items-center justify-between mb-[26px]">
        <div>
          <h1 className="text-[27px] font-semibold text-[#142925]">Security overview</h1>
          <p className="text-[12px] text-[#6b7c77]">A unified view of your school&rsquo;s security posture.</p>
        </div>
        <select
          aria-label="Time range"
          value={hours}
          onChange={(e) => setHours(Number(e.target.value) as 24 | 168)}
          className="bg-white border border-[#e1e8e4] rounded-[6px] px-3 py-2 text-[11px] font-medium text-[#142925]"
        >
          <option value={24}>Last 24 hours</option>
          <option value={168}>Last 7 days</option>
        </select>
      </div>

      <div className="flex gap-4 mb-5">
        <MetricCard
          label="Open incidents"
          value={incidents ? String(active.length) : "—"}
          sub={highPriority > 0 ? `${highPriority} high priority` : "none high priority"}
          subClass="text-[#ad4d28]"
          to="/alerts"
        />
        <MetricCard
          label="Alerts to triage"
          value={stats?.open_findings_count != null ? stats.open_findings_count.toLocaleString() : "—"}
          sub="open or acknowledged"
          subClass="text-[#a86c23]"
          to="/findings"
        />
        <MetricCard
          label="Known indicators"
          value={stats ? stats.indicators_count.toLocaleString() : "—"}
          sub={stats ? `${stats.sources_count} feeds connected` : ""}
          subClass="text-[#147d60]"
          to="/indicators"
        />
        <MetricCard
          label="Events processed"
          value={ingestion ? ingestion.total.toLocaleString() : "—"}
          sub={`${hours}h · all connectors`}
          subClass="text-[#147d60]"
          to="/events"
        />
      </div>

      <div className="flex gap-4 mb-5 items-stretch">
        <div className="bg-white border border-[#e1e8e4] rounded-[10px] p-5 w-[66%]">
          <div className="flex items-center justify-between mb-1">
            <h2 className="text-[14px] font-semibold text-[#142925]">Threat intelligence coverage</h2>
            <span className="bg-[#e7f4ed] text-[#147d60] text-[11px] font-medium rounded-[4px] px-[9px] py-1">
              {stats ? `${stats.sources_count} feeds connected` : "—"}
            </span>
          </div>
          <p className="text-[12px] text-[#6b7c77] mb-3">Where the IP indicators in your feeds are located</p>
          <div className="bg-[#f7faf8] rounded-[6px] p-3 mb-2">
            <CoverageMap countries={coverage?.countries ?? {}} />
          </div>
          <div className="flex items-center justify-between text-[9px] text-[#6b7c77]">
            <div className="flex items-center gap-1.5">
              <span>None</span>
              {([0, 1, 2, 3] as const).map((level) => (
                <span key={level} className="w-[23px] h-[6px] rounded-[2px]" style={{ background: LEVEL_COLOR[level] }} />
              ))}
              <span>Dense</span>
            </div>
            <span>IP indicator coverage · not attack origin · IP geolocation by DB-IP</span>
          </div>
          {coverage && (
            <p className="text-[9px] text-[#6b7c77] mt-1">
              {coverage.geolocated.toLocaleString()} of {coverage.ip_indicators.toLocaleString()} IP indicators located
            </p>
          )}
        </div>

        <IngestionPanel ingestion={ingestion} overall={connectors?.overall} enabledRules={rules?.filter((r) => r.enabled).length} now={now} />
      </div>

      <div className="flex gap-4 items-start">
        <div className="bg-white border border-[#e1e8e4] rounded-[10px] p-5 w-[66%]">
          <div className="flex items-center justify-between mb-2">
            <h2 className="text-[14px] font-semibold text-[#142925]">Needs your attention</h2>
            <Link to="/alerts" className="text-[11px] font-medium text-[#147d60]">
              View all incidents &rarr;
            </Link>
          </div>
          {topIncidents.length === 0 && <p className="text-[12px] text-[#6b7c77] py-3">No open incidents.</p>}
          {topIncidents.map((incident) => {
            const badge = severityBadge(normalizeSeverity(incident.severity))
            return (
              <Link
                to={`/alerts?incident=${incident.id}`}
                key={incident.id}
                className="flex items-center justify-between border-t border-[#e1e8e4] py-2.5 first:border-t-0"
              >
                <div className="flex flex-col gap-0.5">
                  <div className="flex gap-2.5 items-start">
                    <span className="text-[10px] text-[#6b7c77]">INC-{String(incident.id).padStart(4, "0")}</span>
                    <span className="text-[11px] text-[#142925]">{incident.title}</span>
                  </div>
                  <span className="text-[10px] text-[#6b7c77]">Updated {new Date(incident.last_seen).toLocaleString()}</span>
                </div>
                <span className={`${badge.bg} ${badge.text} text-[10px] font-medium rounded-[4px] px-[7px] h-[22px] flex items-center`}>
                  {badge.label}
                </span>
              </Link>
            )
          })}
        </div>

        <div className="bg-white border border-[#e1e8e4] rounded-[10px] p-5 w-[34%]">
          <div className="flex items-center justify-between mb-2">
            <h2 className="text-[14px] font-semibold text-[#142925]">Connectors &amp; tools</h2>
            <span className="text-[10px] text-[#6b7c77]">{me?.role === "admin" ? "Toggle to pause polling" : "Admins can pause connectors"}</span>
          </div>
          <ConnectorList canEdit={me?.role === "admin"} />
        </div>
      </div>
    </div>
  )
}
