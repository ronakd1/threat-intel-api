import { useMemo, useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import {
  listIncidents,
  listUnlinkedFindings,
  getIncident,
  updateIncident,
  type FindingOut,
  type IncidentOut,
} from "../api/incidents"
import { listUsers } from "../api/users"
import { listEvents } from "../api/events"
import { severityBadge, severityFromRiskScore, normalizeSeverity } from "../lib/severity"

type Selected = { kind: "incident"; id: number } | { kind: "finding"; id: number } | null
type StatusFilter = "open" | "resolved" | "all"
type Tab = "investigation" | "alerts" | "events" | "notes"

function formatTime(iso: string) {
  return new Date(iso).toLocaleString(undefined, { hour: "2-digit", minute: "2-digit", month: "short", day: "numeric" })
}

function QueueCard({ incident, selected, onSelect }: { incident: IncidentOut; selected: boolean; onSelect: () => void }) {
  const badge = severityBadge(severityFromRiskScore(incident.risk_score))
  return (
    <button
      type="button"
      onClick={onSelect}
      className={`w-full text-left rounded-[8px] border p-4 flex flex-col gap-[9px] ${
        selected ? "bg-[#eaf4ee] border-[#75ad90]" : "bg-white border-[#e1e8e4]"
      }`}
    >
      <div className="flex items-center justify-between w-full">
        <span className={`text-[10px] font-medium ${selected ? "text-[#147d60]" : "text-[#6b7c77]"}`}>INC-{String(incident.id).padStart(4, "0")}</span>
        <span className={`${badge.bg} ${badge.text} text-[10px] font-medium rounded-[4px] px-[7px] h-[22px] flex items-center`}>{badge.label}</span>
      </div>
      <p className="text-[13px] font-semibold text-[#142925] leading-snug">{incident.title}</p>
      <p className="text-[10px] text-[#6b7c77]">{incident.status}</p>
      <p className="text-[10px] text-[#6b7c77]">Updated {formatTime(incident.last_seen)}</p>
    </button>
  )
}

function FindingCard({ finding, selected, onSelect }: { finding: FindingOut; selected: boolean; onSelect: () => void }) {
  const badge = severityBadge(normalizeSeverity(finding.severity))
  return (
    <button
      type="button"
      onClick={onSelect}
      className={`w-full text-left rounded-[8px] border p-4 flex flex-col gap-[9px] ${
        selected ? "bg-[#eaf4ee] border-[#75ad90]" : "bg-white border-[#e1e8e4]"
      }`}
    >
      <div className="flex items-center justify-between w-full">
        <span className="text-[10px] text-[#6b7c77]">{finding.rule_id}</span>
        <span className={`${badge.bg} ${badge.text} text-[10px] font-medium rounded-[4px] px-[7px] h-[22px] flex items-center`}>{badge.label}</span>
      </div>
      <p className="text-[13px] font-semibold text-[#142925] leading-snug">{finding.explanation}</p>
      <p className="text-[10px] text-[#6b7c77]">unlinked finding · {formatTime(finding.occurred_at)}</p>
    </button>
  )
}

function IncidentDetail({ incidentId }: { incidentId: number }) {
  const queryClient = useQueryClient()
  const [assigneeId, setAssigneeId] = useState<string>("")
  const [actionError, setActionError] = useState<string | null>(null)
  const [tab, setTab] = useState<Tab>("investigation")
  const { data } = useQuery({ queryKey: ["incident", incidentId], queryFn: () => getIncident(incidentId) })
  const { data: users } = useQuery({ queryKey: ["users"], queryFn: listUsers })

  const evidenceIds = useMemo(
    () => Array.from(new Set((data?.findings ?? []).flatMap((f) => f.evidence_event_ids))),
    [data]
  )
  const { data: recentEvents } = useQuery({
    queryKey: ["events", "recent-window"],
    queryFn: () => listEvents({ limit: 500 }),
    enabled: evidenceIds.length > 0,
  })
  const evidenceEvents = (recentEvents ?? []).filter((e) => evidenceIds.includes(e.id))

  if (!data) return null
  const { incident, findings } = data
  const badge = severityBadge(severityFromRiskScore(incident.risk_score))
  const first = findings[0]

  async function handleClose() {
    setActionError(null)
    try {
      await updateIncident(incidentId, { status: "resolved" })
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "failed to close incident")
      return
    }
    queryClient.invalidateQueries({ queryKey: ["incidents"] })
    queryClient.invalidateQueries({ queryKey: ["incident", incidentId] })
  }

  async function handleAssign() {
    if (!assigneeId) return
    setActionError(null)
    try {
      await updateIncident(incidentId, { assigned_user_id: Number(assigneeId) })
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "failed to assign analyst")
      return
    }
    queryClient.invalidateQueries({ queryKey: ["incident", incidentId] })
  }

  return (
    <div className="bg-white border border-[#e1e8e4] rounded-[10px] p-[23px] flex-1">
      <div className="flex items-center justify-between mb-[14px]">
        <div className="flex items-center gap-2.5">
          <span className="text-[#6b7c77] text-[11px]">INC-{String(incident.id).padStart(4, "0")}</span>
          <span className={`${badge.bg} ${badge.text} text-[10px] font-medium rounded-[4px] px-[7px] h-[22px] flex items-center`}>{badge.label}</span>
          <span className="bg-[#e7f4ed] text-[#147d60] text-[10px] font-medium rounded-[4px] px-[7px] h-[22px] flex items-center capitalize">
            {incident.status}
          </span>
        </div>
        <span className="text-[11px] text-[#6b7c77]">Opened {formatTime(incident.first_seen)}</span>
      </div>

      <h2 className="text-[20px] font-semibold text-[#142925] mb-4">{incident.title}</h2>

      {actionError && <p className="text-[#ae4e2b] text-[11px] mb-2">{actionError}</p>}

      <div className="flex items-center justify-between mb-[18px]">
        <div className="flex items-center gap-4 text-[11px]">
          <label className="flex items-center gap-1.5">
            <span className="sr-only" id="assignee-select-label">Assign to analyst</span>
            <span className="text-[#142925]">Assigned to</span>
            <select
              aria-labelledby="assignee-select-label"
              className="border border-[#e1e8e4] rounded px-1.5 py-0.5 text-[#142925]"
              value={assigneeId}
              onChange={(e) => setAssigneeId(e.target.value)}
            >
              <option value="">Select analyst&hellip;</option>
              {(users ?? []).map((u) => (
                <option key={u.id} value={u.id}>{u.username}</option>
              ))}
            </select>
          </label>
          <span className="text-[#6b7c77]">
            {findings.length} alerts &middot; {evidenceIds.length} events
          </span>
        </div>
        <div className="flex gap-2">
          <button onClick={handleAssign} className="border border-[#e1e8e4] rounded-[6px] px-3.5 py-2 text-[11px] font-medium text-[#142925]">
            Assign Analyst
          </button>
          <button onClick={handleClose} className="bg-[#147d60] text-white rounded-[6px] px-3.5 py-2 text-[11px] font-medium">
            Resolve incident
          </button>
        </div>
      </div>

      <div className="flex gap-6 border-b border-[#e1e8e4] mb-4 text-[12px]">
        {([
          ["investigation", "Investigation"],
          ["alerts", `Alerts  ${findings.length}`],
          ["events", `Events  ${evidenceIds.length}`],
          ["notes", "Activity & notes"],
        ] as [Tab, string][]).map(([key, label]) => (
          <button
            key={key}
            onClick={() => setTab(key)}
            className={`pb-2.5 -mb-px border-b-2 ${tab === key ? "border-[#147d60] text-[#147d60] font-semibold" : "border-transparent text-[#6b7c77]"}`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === "investigation" && (
        <div className="flex flex-col gap-4">
          <div className="grid grid-cols-3 gap-px bg-[#e1e8e4] rounded-[6px] overflow-hidden border border-[#e1e8e4]">
            <div className="bg-[#f7faf8] p-3">
              <div className="text-[10px] text-[#6b7c77] mb-1.5">IDENTITY</div>
              <div className="text-[15px] font-semibold text-[#142925]">{first?.identity_id != null ? `#${first.identity_id}` : "—"}</div>
            </div>
            <div className="bg-[#f7faf8] p-3">
              <div className="text-[10px] text-[#6b7c77] mb-1.5">DEVICE</div>
              <div className="text-[15px] font-semibold text-[#142925]">{first?.hostname ?? (first?.device_id != null ? `#${first.device_id}` : "—")}</div>
            </div>
            <div className="bg-[#f7faf8] p-3">
              <div className="text-[10px] text-[#6b7c77] mb-1.5">SOURCE IP</div>
              <div className="text-[15px] font-semibold text-[#142925]">{first?.src_ip ?? "—"}</div>
            </div>
          </div>

          <div>
            <h3 className="text-[12px] font-semibold text-[#142925] mb-2">How the activity unfolded</h3>
            <div className="flex gap-4 overflow-x-auto">
              {findings.map((f, i) => (
                <div key={f.id} className="bg-[#f7faf8] rounded-[6px] p-3 flex-1 min-w-[220px]">
                  <div className="flex items-center justify-between mb-2">
                    <span className="bg-[#e1e8e4] text-[#142925] text-[10px] font-medium rounded px-1.5 py-0.5">{String(i + 1).padStart(2, "0")}</span>
                    <span className="text-[10px] text-[#6b7c77]">{formatTime(f.occurred_at)}</span>
                  </div>
                  <p className="text-[11px] text-[#142925]">{f.explanation}</p>
                  <p className="text-[9px] text-[#6b7c77] mt-1">{f.rule_id}</p>
                </div>
              ))}
            </div>
          </div>

          {evidenceEvents.length > 0 && (
            <div>
              <h3 className="text-[12px] font-semibold text-[#142925] mb-2">Supporting evidence</h3>
              <table className="w-full text-[10px]">
                <thead>
                  <tr className="text-[#6b7c77] text-left">
                    <th className="font-normal pb-1.5">TIME (UTC)</th>
                    <th className="font-normal pb-1.5">EVENT</th>
                    <th className="font-normal pb-1.5">ACTIVITY</th>
                    <th className="font-normal pb-1.5">OUTCOME</th>
                  </tr>
                </thead>
                <tbody>
                  {evidenceEvents.map((e) => (
                    <tr key={e.id} className="border-t border-[#e1e8e4]">
                      <td className="py-1.5 text-[#142925]">{new Date(e.event_time).toLocaleTimeString()}</td>
                      <td className="py-1.5 text-[#142925]">{e.action}</td>
                      <td className="py-1.5 text-[#142925]">{e.category} &middot; {e.hostname ?? e.src_ip ?? ""}</td>
                      <td className={`py-1.5 ${e.outcome === "success" ? "text-[#147d60]" : "text-[#ae4e2b]"}`}>{e.outcome}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {tab === "alerts" && (
        <div className="flex flex-col gap-2">
          {findings.map((f) => {
            const fBadge = severityBadge(normalizeSeverity(f.severity))
            return (
              <div key={f.id} className="border border-[#e1e8e4] rounded-[6px] p-3 flex items-center justify-between">
                <div>
                  <div className="text-[12px] font-medium text-[#142925]">{f.rule_id} &middot; {f.explanation}</div>
                  <div className="text-[10px] text-[#6b7c77]">{formatTime(f.occurred_at)}</div>
                </div>
                <span className={`${fBadge.bg} ${fBadge.text} text-[10px] font-medium rounded-[4px] px-[7px] h-[22px] flex items-center`}>{fBadge.label}</span>
              </div>
            )
          })}
        </div>
      )}

      {tab === "events" && (
        <table className="w-full text-[10px]">
          <thead>
            <tr className="text-[#6b7c77] text-left">
              <th className="font-normal pb-1.5">TIME (UTC)</th>
              <th className="font-normal pb-1.5">EVENT</th>
              <th className="font-normal pb-1.5">ACTIVITY</th>
              <th className="font-normal pb-1.5">OUTCOME</th>
            </tr>
          </thead>
          <tbody>
            {evidenceEvents.map((e) => (
              <tr key={e.id} className="border-t border-[#e1e8e4]">
                <td className="py-1.5 text-[#142925]">{new Date(e.event_time).toLocaleTimeString()}</td>
                <td className="py-1.5 text-[#142925]">{e.action}</td>
                <td className="py-1.5 text-[#142925]">{e.category} &middot; {e.hostname ?? e.src_ip ?? ""}</td>
                <td className={`py-1.5 ${e.outcome === "success" ? "text-[#147d60]" : "text-[#ae4e2b]"}`}>{e.outcome}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {tab === "notes" && <p className="text-[12px] text-[#6b7c77]">No activity notes yet.</p>}
    </div>
  )
}

function FindingDetail({ finding }: { finding: FindingOut }) {
  const badge = severityBadge(normalizeSeverity(finding.severity))
  return (
    <div className="bg-white border border-[#e1e8e4] rounded-[10px] p-[23px] flex-1">
      <div className="flex items-center gap-2.5 mb-2">
        <span className="text-[#6b7c77] text-[11px]">{finding.rule_id}</span>
        <span className={`${badge.bg} ${badge.text} text-[10px] font-medium rounded-[4px] px-[7px] h-[22px] flex items-center`}>{badge.label}</span>
      </div>
      <h2 className="text-[20px] font-semibold text-[#142925] mb-1">{finding.explanation}</h2>
      <p className="text-[11px] text-[#6b7c77]">#{finding.id} &middot; not yet linked to an incident</p>
    </div>
  )
}

export function InvestigatePage() {
  const [selected, setSelected] = useState<Selected>(null)
  const [search, setSearch] = useState("")
  const [status, setStatus] = useState<StatusFilter>("open")

  const { data: incidents, error: incidentsError, isPending: incidentsPending } = useQuery({
    queryKey: ["incidents"],
    queryFn: () => listIncidents(),
  })
  const { data: findings, isPending: findingsPending } = useQuery({
    queryKey: ["unlinked-findings"],
    queryFn: () => listUnlinkedFindings(),
  })

  const selectedFinding = selected?.kind === "finding" ? (findings ?? []).find((f) => f.id === selected.id) : undefined

  const filteredIncidents = (incidents ?? []).filter((i) => {
    if (status === "open" && i.status === "resolved") return false
    if (status === "resolved" && i.status !== "resolved") return false
    if (search && !i.title.toLowerCase().includes(search.toLowerCase())) return false
    return true
  })

  if (incidentsPending || findingsPending) return <div className="px-8 py-6 min-h-screen bg-[#f4f7f5] text-[#6b7c77] text-sm">Loading...</div>
  if (incidentsError) {
    return (
      <div className="px-8 py-6 min-h-screen bg-[#f4f7f5] text-[#ae4e2b] text-sm">
        {incidentsError instanceof Error ? incidentsError.message : "failed to load incidents"}
      </div>
    )
  }

  return (
    <div className="px-8 py-[26px] min-h-screen bg-[#f4f7f5]">
      <div className="flex items-center justify-between mb-[26px]">
        <div>
          <h1 className="text-[27px] font-semibold text-[#142925]">Incident workspace</h1>
          <p className="text-[12px] text-[#6b7c77]">Triage, connect the evidence, and move investigations forward.</p>
        </div>
        <button className="bg-[#147d60] text-white rounded-[6px] px-3.5 py-2 text-[11px] font-medium">Create incident</button>
      </div>

      <div className="flex items-center justify-between mb-[20px]">
        <div className="flex gap-2.5">
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="&#8981;  Search incidents"
            className="bg-white border border-[#e1e8e4] rounded-[5px] h-8 px-3 text-[11px] font-medium text-[#142925] placeholder:text-[#142925] w-[160px]"
          />
          <select
            value={status}
            onChange={(e) => setStatus(e.target.value as StatusFilter)}
            className="bg-white border border-[#e1e8e4] rounded-[5px] h-8 px-3 text-[11px] font-medium text-[#142925]"
          >
            <option value="open">Status: Open</option>
            <option value="resolved">Status: Resolved</option>
            <option value="all">Status: All</option>
          </select>
        </div>
        <span className="text-[10px] text-[#6b7c77]">{filteredIncidents.length} open incidents &middot; Updated just now</span>
      </div>

      <div className="flex gap-[20px] items-start">
        <div className="w-[288px] flex-shrink-0 flex flex-col gap-3">
          <div className="flex items-center justify-between">
            <h2 className="text-[12px] font-semibold text-[#142925]">Your investigation queue</h2>
            <span className="text-[11px] text-[#6b7c77]">{filteredIncidents.length}</span>
          </div>

          {filteredIncidents.map((incident) => (
            <QueueCard
              key={incident.id}
              incident={incident}
              selected={selected?.kind === "incident" && selected.id === incident.id}
              onSelect={() => setSelected({ kind: "incident", id: incident.id })}
            />
          ))}

          {(findings ?? []).map((finding) => (
            <FindingCard
              key={finding.id}
              finding={finding}
              selected={selected?.kind === "finding" && selected.id === finding.id}
              onSelect={() => setSelected({ kind: "finding", id: finding.id })}
            />
          ))}

          <div className="bg-[#e8efeb] rounded-[8px] p-4 flex flex-col gap-2">
            <p className="text-[12px] font-semibold text-[#142925]">Built around the investigation</p>
            <p className="text-[11px] text-[#6b7c77] leading-relaxed">
              Events &rarr; Alerts &rarr; Incidents. Correlated activity is grouped by identity, so evidence stays connected.
            </p>
            <p className="text-[10px] text-[#147d60] font-medium">Current telemetry: Active Directory</p>
          </div>
        </div>

        {selected?.kind === "incident" && <IncidentDetail incidentId={selected.id} />}
        {selected?.kind === "finding" && selectedFinding && <FindingDetail finding={selectedFinding} />}
        {!selected && (
          <div className="bg-white border border-[#e1e8e4] rounded-[10px] flex-1 flex items-center justify-center text-[#6b7c77] text-[12px] min-h-[300px]">
            Select an item to view details.
          </div>
        )}
      </div>
    </div>
  )
}
