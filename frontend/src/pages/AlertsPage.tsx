import { Fragment, useState } from "react"
import { Link } from "react-router-dom"
import { EvidenceTable } from "../components/EvidenceTable"
import { fetchEvidence } from "../lib/evidence"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { listFindings, updateFinding, type FindingOut, type FindingStatus } from "../api/findings"
import { normalizeSeverity, severityBadge } from "../lib/severity"
import { LIVE_REFETCH_MS } from "../lib/live"

const PAGE_SIZE = 50

const FILTERS: { value: string; label: string; statuses: FindingStatus[] }[] = [
  { value: "to_triage", label: "To triage", statuses: ["open", "acknowledged"] },
  { value: "open", label: "Open", statuses: ["open"] },
  { value: "acknowledged", label: "Acknowledged", statuses: ["acknowledged"] },
  { value: "resolved", label: "Resolved", statuses: ["resolved"] },
  { value: "false_positive", label: "False positive", statuses: ["false_positive"] },
  { value: "all", label: "All", statuses: ["open", "acknowledged", "resolved", "false_positive"] },
]

const STATUS_LABEL: Record<FindingStatus, string> = {
  open: "Open",
  acknowledged: "Acknowledged",
  resolved: "Resolved",
  false_positive: "False positive",
}

// acknowledge only makes sense from open; anything closed by mistake can go back to open
const ACTIONS: { status: FindingStatus; label: string; from: FindingStatus[] }[] = [
  { status: "acknowledged", label: "Acknowledge", from: ["open"] },
  { status: "resolved", label: "Resolve", from: ["open", "acknowledged", "false_positive"] },
  { status: "false_positive", label: "False positive", from: ["open", "acknowledged", "resolved"] },
  { status: "open", label: "Reopen", from: ["acknowledged", "resolved", "false_positive"] },
]

function who(f: FindingOut) {
  return f.hostname ?? f.src_ip ?? f.username ?? (f.identity_id != null ? `identity #${f.identity_id}` : "—")
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <div className="text-[10px] text-[#6b7c77] mb-0.5">{label}</div>
      <div className="text-[11px] text-[#142925]">{children}</div>
    </div>
  )
}

function AlertDetail({ finding }: { finding: FindingOut }) {
  const { data: events, isError } = useQuery({
    queryKey: ["evidence", finding.id, finding.evidence_event_ids],
    queryFn: () => fetchEvidence(finding.evidence_event_ids),
  })
  return (
    <div data-testid="alert-detail" className="space-y-4">
      <div className="grid grid-cols-4 gap-4">
        <Field label="Why it fired">{finding.explanation}</Field>
        <Field label="Rule">{finding.rule_id} · v{finding.rule_version}</Field>
        <Field label="Incident">
          {finding.incident_id != null
            ? <Link to={`/alerts?incident=${finding.incident_id}`} className="text-[#147d60] font-medium hover:underline">INC-{String(finding.incident_id).padStart(4, "0")}</Link>
            : <span className="text-[#6b7c77]">Not part of an incident</span>}
        </Field>
        <Field label="Detected">{new Date(finding.occurred_at).toLocaleString()}</Field>
        <Field label="User">{finding.username ?? (finding.identity_id != null ? `identity #${finding.identity_id}` : "—")}</Field>
        <Field label="Host">{finding.hostname ?? "—"}</Field>
        <Field label="Source IP">{finding.src_ip ?? "—"}</Field>
        <Field label="Evidence">{finding.evidence_event_ids.length} event{finding.evidence_event_ids.length === 1 ? "" : "s"}</Field>
      </div>
      <div>
        <div className="text-[10px] text-[#6b7c77] mb-1">Evidence · click an event for its raw log</div>
        {isError && <p className="text-[11px] text-[#ad4d28]">Couldn&rsquo;t load evidence.</p>}
        {!events && !isError && <p className="text-[11px] text-[#6b7c77]">Loading evidence…</p>}
        {events && <EvidenceTable ids={finding.evidence_event_ids} events={events} />}
      </div>
    </div>
  )
}

export function AlertsPage() {
  const queryClient = useQueryClient()
  const [filter, setFilter] = useState("to_triage")
  const [offset, setOffset] = useState(0)
  const [expanded, setExpanded] = useState<number | null>(null)
  const statuses = FILTERS.find((f) => f.value === filter)!.statuses
  const filters = { status: statuses, unlinked: false, limit: PAGE_SIZE, offset }

  const { data: findings, isLoading, isError } = useQuery({
    queryKey: ["findings", filters],
    queryFn: () => listFindings(filters),
    refetchInterval: LIVE_REFETCH_MS,
  })
  const triage = useMutation({
    mutationFn: ({ id, status }: { id: number; status: FindingStatus }) => updateFinding(id, { status }),
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: ["findings"] })
      queryClient.invalidateQueries({ queryKey: ["stats"] })
    },
  })

  return (
    <div className="px-8 py-[26px] min-h-screen bg-[#f4f7f5]">
      <div className="flex items-center justify-between mb-[22px]">
        <div>
          <h1 className="text-[27px] font-semibold text-[#142925]">Alerts</h1>
          <p className="text-[12px] text-[#6b7c77]">Every rule match. Triage each one: acknowledge it while you look, then resolve it or mark it a false positive.</p>
        </div>
        <label className="flex items-center gap-2 text-[11px] text-[#6b7c77]">
          Status
          <select
            aria-label="Status"
            value={filter}
            onChange={(e) => { setFilter(e.target.value); setOffset(0) }}
            className="bg-white border border-[#e1e8e4] rounded-[6px] px-3 py-2 text-[11px] font-medium text-[#142925]"
          >
            {FILTERS.map((f) => <option key={f.value} value={f.value}>{f.label}</option>)}
          </select>
        </label>
      </div>

      <div className="bg-white border border-[#e1e8e4] rounded-[10px] overflow-hidden">
        {isError && <p className="text-[12px] text-[#ad4d28] p-5">Couldn&rsquo;t load alerts.</p>}
        {isLoading && <p className="text-[12px] text-[#6b7c77] p-5">Loading alerts…</p>}
        {findings && findings.length === 0 && <p className="text-[12px] text-[#6b7c77] p-5">No alerts match this filter.</p>}
        {findings && findings.length > 0 && (
          <table className="w-full text-[11px]">
            <thead className="bg-[#f7faf8] text-[#6b7c77] text-left">
              <tr>
                <th className="px-4 py-2 font-medium">Severity</th>
                <th className="px-4 py-2 font-medium">Rule</th>
                <th className="px-4 py-2 font-medium">Host / source</th>
                <th className="px-4 py-2 font-medium">When</th>
                <th className="px-4 py-2 font-medium">Status</th>
                <th className="px-4 py-2 font-medium" />
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => {
                const badge = severityBadge(normalizeSeverity(f.severity))
                const isOpen = expanded === f.id
                return (
                  <Fragment key={f.id}>
                  <tr className="border-t border-[#e1e8e4] align-top">
                    <td className="px-4 py-2.5">
                      <span className={`${badge.bg} ${badge.text} text-[10px] font-medium rounded-[4px] px-[7px] py-0.5`}>{badge.label}</span>
                    </td>
                    <td className="px-4 py-2.5">
                      <button
                        type="button"
                        aria-expanded={isOpen}
                        aria-label={`${isOpen ? "Hide" : "Show"} details for ${f.rule_title ?? f.rule_id}`}
                        onClick={() => setExpanded(isOpen ? null : f.id)}
                        className="text-left group"
                      >
                        <div className="text-[#142925] font-medium group-hover:underline">
                          <span className="inline-block w-3 text-[#6b7c77]">{isOpen ? "▾" : "▸"}</span>{f.rule_title ?? f.rule_id}
                        </div>
                        <div className="text-[10px] text-[#6b7c77] pl-3">{f.rule_id} · {f.explanation}</div>
                      </button>
                    </td>
                    <td className="px-4 py-2.5 text-[#142925]">
                      {f.hostname ? <Link to={`/events?q=${encodeURIComponent(f.hostname)}`} className="hover:underline">{f.hostname}</Link> : who(f)}
                    </td>
                    <td className="px-4 py-2.5 text-[#6b7c77] whitespace-nowrap">{new Date(f.occurred_at).toLocaleString()}</td>
                    <td className="px-4 py-2.5 text-[#142925]">{STATUS_LABEL[f.status]}</td>
                    <td className="px-4 py-2.5">
                      <div className="flex gap-1.5 justify-end">
                        {ACTIONS.filter((a) => a.from.includes(f.status)).map((a) => (
                          <button
                            key={a.status}
                            type="button"
                            disabled={triage.isPending}
                            onClick={() => triage.mutate({ id: f.id, status: a.status })}
                            className="border border-[#e1e8e4] rounded-[5px] px-2 py-1 text-[10px] text-[#142925] hover:bg-[#f4f7f5] disabled:opacity-50"
                          >
                            {a.label}
                          </button>
                        ))}
                      </div>
                    </td>
                  </tr>
                  {isOpen && (
                    <tr className="bg-[#fbfcfb]">
                      <td colSpan={6} className="px-6 py-4 border-t border-[#eef2ef]">
                        <AlertDetail finding={f} />
                      </td>
                    </tr>
                  )}
                  </Fragment>
                )
              })}
            </tbody>
          </table>
        )}
      </div>

      <div className="flex items-center justify-end gap-2 mt-3 text-[11px]">
        <button type="button" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))} className="border border-[#e1e8e4] bg-white rounded-[6px] px-3 py-1.5 disabled:opacity-40">
          Previous
        </button>
        <button type="button" disabled={(findings?.length ?? 0) < PAGE_SIZE} onClick={() => setOffset(offset + PAGE_SIZE)} className="border border-[#e1e8e4] bg-white rounded-[6px] px-3 py-1.5 disabled:opacity-40">
          Next
        </button>
      </div>
    </div>
  )
}
