import { useQuery } from "@tanstack/react-query"
import { Link } from "react-router-dom"
import { getStats } from "../api/stats"
import { listIncidents } from "../api/incidents"
import { listRules } from "../api/rules"
import { CoverageMap } from "../components/CoverageMap"
import { severityBadge, severityFromRiskScore } from "../lib/severity"

const INGESTION_HOURS = [345, 285, 240, 210, 180, 270, 420, 840, 1380, 1215, 1425, 1035, 1245, 1500, 1140, 1260, 1365, 1050, 945, 735, 780, 585, 495, 420]
const MAX_HOUR = Math.max(...INGESTION_HOURS)

const CONNECTORS = [
  { name: "Active Directory", status: "Receiving · last output 8s ago", enabled: true },
  { name: "Windows Defender", status: "Receiving · last output 8s ago", enabled: true },
  { name: "Cisco Meraki", status: "Receiving · last output 8s ago", enabled: true },
]

function MetricCard({ label, value, sub, subClass }: { label: string; value: string; sub: string; subClass: string }) {
  return (
    <div className="bg-white border border-[#e1e8e4] rounded-[10px] p-5 flex flex-col gap-1.5 flex-1">
      <div className="flex items-center justify-between text-[#6b7c77]">
        <span className="text-[11px] font-medium">{label}</span>
        <span className="text-[13px]">&#8599;</span>
      </div>
      <div className="flex items-center justify-between">
        <span className="text-[28px] font-semibold text-[#142925]">{value}</span>
        <span className={`text-[10px] font-medium ${subClass}`}>{sub}</span>
      </div>
    </div>
  )
}

export function HomePage() {
  const { data: stats } = useQuery({ queryKey: ["stats"], queryFn: getStats })
  const { data: incidents } = useQuery({ queryKey: ["incidents"], queryFn: () => listIncidents() })
  const { data: rules } = useQuery({ queryKey: ["rules"], queryFn: () => listRules() })

  const active = (incidents ?? []).filter((i) => i.status !== "resolved")
  const highPriority = active.filter((i) => severityFromRiskScore(i.risk_score) === "high").length
  const topIncidents = [...active].sort((a, b) => (b.risk_score ?? 0) - (a.risk_score ?? 0)).slice(0, 4)

  return (
    <div className="px-8 py-[26px] min-h-screen bg-[#f4f7f5]">
      <div className="flex items-center justify-between mb-[26px]">
        <div>
          <h1 className="text-[27px] font-semibold text-[#142925]">Security overview</h1>
          <p className="text-[12px] text-[#6b7c77]">A unified view of your school&rsquo;s security posture.</p>
        </div>
        <div className="bg-white border border-[#e1e8e4] rounded-[6px] px-3.5 py-2 text-[11px] font-medium text-[#142925]">
          Last 24 hours &#8964;
        </div>
      </div>

      <div className="flex gap-4 mb-5">
        <MetricCard
          label="Open incidents"
          value={String(active.length)}
          sub={highPriority > 0 ? `${highPriority} high priority` : "none high priority"}
          subClass="text-[#ad4d28]"
        />
        <MetricCard
          label="Alerts to triage"
          value={stats?.open_alerts_count != null ? String(stats.open_alerts_count) : "—"}
          sub="unresolved findings"
          subClass="text-[#a86c23]"
        />
        <MetricCard
          label="Known indicators"
          value={stats ? stats.indicators_count.toLocaleString() : "—"}
          sub={stats ? `${stats.sources_count} feeds connected` : ""}
          subClass="text-[#147d60]"
        />
        <MetricCard label="Events processed" value={INGESTION_HOURS.reduce((a, b) => a + b, 0).toLocaleString()} sub="Active Directory · illustrative" subClass="text-[#147d60]" />
      </div>

      <div className="flex gap-4 mb-5 items-stretch">
        <div className="bg-white border border-[#e1e8e4] rounded-[10px] p-5 w-[66%]">
          <div className="flex items-center justify-between mb-1">
            <h2 className="text-[14px] font-semibold text-[#142925]">Threat intelligence coverage</h2>
            <span className="bg-[#e7f4ed] text-[#147d60] text-[11px] font-medium rounded-[4px] px-[9px] py-1">
              {stats ? `${stats.sources_count} feeds connected` : "—"}
            </span>
          </div>
          <p className="text-[12px] text-[#6b7c77] mb-3">Geographic coverage density across your indicator sources</p>
          <div className="bg-[#f7faf8] rounded-[6px] p-3 mb-2">
            <CoverageMap />
          </div>
          <div className="flex items-center justify-between text-[9px] text-[#6b7c77]">
            <div className="flex items-center gap-1.5">
              <span>Sparse</span>
              <span className="w-[23px] h-[6px] rounded-[2px] bg-[#d6dfd8]" />
              <span className="w-[23px] h-[6px] rounded-[2px] bg-[#acceb8]" />
              <span className="w-[23px] h-[6px] rounded-[2px] bg-[#74ad8b]" />
              <span className="w-[23px] h-[6px] rounded-[2px] bg-[#248460]" />
              <span>Dense</span>
            </div>
            <span>Illustrative coverage · Not attack origin</span>
          </div>
        </div>

        <div className="bg-white border border-[#e1e8e4] rounded-[10px] p-5 w-[34%] flex flex-col gap-4">
          <div className="flex items-center justify-between">
            <h2 className="text-[14px] font-semibold text-[#142925]">Event ingestion</h2>
            <span className="bg-[#e7f4ed] text-[#147d60] text-[10px] font-medium rounded-[4px] px-[7px] py-1">Healthy</span>
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-[29px] font-semibold text-[#142925]">{INGESTION_HOURS.reduce((a, b) => a + b, 0).toLocaleString()}</span>
            <span className="text-[10px] text-[#6b7c77]">events / 24h</span>
          </div>
          <div className="flex items-end gap-[5px] h-[126px]">
            {INGESTION_HOURS.map((v, i) => (
              <div key={i} className={`flex-1 rounded-[2px] ${i === 23 ? "bg-[#147d60]" : "bg-[#74b79a]"}`} style={{ height: `${(v / MAX_HOUR) * 100}%` }} />
            ))}
          </div>
          <div className="flex items-center justify-between text-[9px] text-[#6b7c77]">
            <span>00:00</span>
            <span>12:00</span>
            <span>23:59</span>
          </div>
          <div className="flex items-center justify-between text-[10px]">
            <span className="text-[#6b7c77]">Last received 8 seconds ago</span>
            {rules && <span className="text-[#147d60] font-medium">{rules.filter((r) => r.enabled).length} rules enabled</span>}
          </div>
        </div>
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
            const badge = severityBadge(severityFromRiskScore(incident.risk_score))
            return (
              <Link
                to="/alerts"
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
            <Link to="/sources" className="text-[11px] font-medium text-[#147d60]">
              Manage &rarr;
            </Link>
          </div>
          {CONNECTORS.map((c) => (
            <div key={c.name} className="flex items-center justify-between py-2.5 border-t border-[#e1e8e4] first:border-t-0">
              <div>
                <div className="text-[12px] font-medium text-[#142925]">{c.name}</div>
                <div className="text-[10px] text-[#6b7c77]">{c.status}</div>
              </div>
              <span
                className={`relative inline-flex h-[18px] w-[30px] items-center rounded-full ${c.enabled ? "bg-[#147d60]" : "bg-[#d6dfd8]"}`}
                aria-label={c.enabled ? `${c.name} enabled` : `${c.name} not configured`}
              >
                <span className={`inline-block h-[14px] w-[14px] transform rounded-full bg-white transition ${c.enabled ? "translate-x-[14px]" : "translate-x-[2px]"}`} />
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
