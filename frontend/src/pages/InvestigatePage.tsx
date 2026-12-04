import { useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { listIncidents, listUnlinkedFindings, getIncident, updateIncident, type FindingOut } from "../api/incidents"
import { listUsers } from "../api/users"

type Selected = { kind: "incident"; id: number } | { kind: "finding"; id: number } | null

function ListPane({ selected, onSelect }: { selected: Selected; onSelect: (s: Selected) => void }) {
  const { data: incidents, error: incidentsError, isPending: incidentsPending } = useQuery({
    queryKey: ["incidents"],
    queryFn: () => listIncidents(),
  })
  const { data: findings, isPending: findingsPending } = useQuery({
    queryKey: ["unlinked-findings"],
    queryFn: () => listUnlinkedFindings(),
  })

  if (incidentsPending || findingsPending) return <p>Loading...</p>
  if (incidentsError) return <p className="text-red-600">{incidentsError instanceof Error ? incidentsError.message : "failed to load incidents"}</p>

  const active = (incidents ?? []).filter((i) => i.status !== "resolved")
  const historical = (incidents ?? []).filter((i) => i.status === "resolved")

  return (
    <div className="w-2/5 border-r dark:border-slate-700 pr-4 overflow-y-auto">
      <h2 className="text-xs font-semibold text-gray-500 mb-2">ACTIVE ({active.length})</h2>
      {active.map((incident) => (
        <div
          key={incident.id}
          onClick={() => onSelect({ kind: "incident", id: incident.id })}
          className={`p-2 rounded cursor-pointer border-l-4 mb-1 ${selected?.kind === "incident" && selected.id === incident.id ? "border-blue-500 bg-gray-50 dark:bg-slate-800" : "border-transparent"}`}
        >
          <div className="text-sm font-semibold">{incident.title}</div>
          <div className="text-xs text-gray-500">#{incident.id} · {incident.status}</div>
        </div>
      ))}

      {(findings ?? []).map((finding) => (
        <div
          key={finding.id}
          onClick={() => onSelect({ kind: "finding", id: finding.id })}
          className={`p-2 rounded cursor-pointer border-l-4 mb-1 ${selected?.kind === "finding" && selected.id === finding.id ? "border-blue-500 bg-gray-50 dark:bg-slate-800" : "border-transparent"}`}
        >
          <div className="text-sm font-semibold">{finding.rule_id} · {finding.explanation}</div>
          <div className="text-xs text-gray-500">#{finding.id} · unlinked finding</div>
        </div>
      ))}

      {historical.length > 0 && (
        <>
          <h2 className="text-xs font-semibold text-gray-500 mt-4 mb-2">HISTORICAL ({historical.length})</h2>
          {historical.map((incident) => (
            <div
              key={incident.id}
              onClick={() => onSelect({ kind: "incident", id: incident.id })}
              className={`p-2 rounded cursor-pointer border-l-4 mb-1 opacity-60 ${selected?.kind === "incident" && selected.id === incident.id ? "border-blue-500" : "border-transparent"}`}
            >
              <div className="text-sm font-semibold">{incident.title}</div>
              <div className="text-xs text-gray-500">#{incident.id} · {incident.status}</div>
            </div>
          ))}
        </>
      )}
    </div>
  )
}

function IncidentDetail({ incidentId }: { incidentId: number }) {
  const queryClient = useQueryClient()
  const [assigneeId, setAssigneeId] = useState<string>("")
  const [actionError, setActionError] = useState<string | null>(null)
  const { data } = useQuery({ queryKey: ["incident", incidentId], queryFn: () => getIncident(incidentId) })
  const { data: users } = useQuery({ queryKey: ["users"], queryFn: listUsers })

  if (!data) return null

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
    <div className="flex-1 pl-4">
      <h2 className="text-lg font-semibold">{data.incident.title}</h2>
      <div className="text-xs text-gray-500 mb-3">#{data.incident.id} · {data.incident.status}</div>

      {actionError && <p className="text-red-600 text-sm mb-2">{actionError}</p>}

      <div className="flex gap-2 mb-4">
        <button onClick={handleClose} className="border rounded px-3 py-1 dark:border-slate-700">Close Incident</button>
        <label htmlFor="assignee-select" className="sr-only">Assign to analyst</label>
        <select id="assignee-select" className="border rounded px-2 py-1 dark:bg-slate-900 dark:border-slate-700" value={assigneeId} onChange={(e) => setAssigneeId(e.target.value)}>
          <option value="">Select analyst...</option>
          {(users ?? []).map((u) => (
            <option key={u.id} value={u.id}>{u.username}</option>
          ))}
        </select>
        <button onClick={handleAssign} className="border rounded px-3 py-1 dark:border-slate-700">Assign Analyst</button>
      </div>

      <h3 className="text-sm font-semibold mb-2">Linked Findings</h3>
      {data.findings.map((finding: FindingOut) => (
        <div key={finding.id} className="border rounded p-2 mb-2 dark:border-slate-700">
          <div className="text-sm font-semibold">{finding.rule_id} · {finding.explanation}</div>
          <div className="text-xs text-gray-500">{finding.occurred_at}</div>
        </div>
      ))}
    </div>
  )
}

function FindingDetail({ finding }: { finding: FindingOut }) {
  return (
    <div className="flex-1 pl-4">
      <h2 className="text-lg font-semibold">{finding.rule_id} · {finding.explanation}</h2>
      <div className="text-xs text-gray-500 mb-3">#{finding.id} · not yet linked to an incident</div>
    </div>
  )
}

export function InvestigatePage() {
  const [selected, setSelected] = useState<Selected>(null)
  const { data: findings } = useQuery({ queryKey: ["unlinked-findings"], queryFn: () => listUnlinkedFindings() })

  const selectedFinding = selected?.kind === "finding" ? (findings ?? []).find((f) => f.id === selected.id) : undefined

  return (
    <div className="p-6 dark:text-slate-100 flex" style={{ minHeight: "70vh" }}>
      <ListPane selected={selected} onSelect={setSelected} />
      {selected?.kind === "incident" && <IncidentDetail incidentId={selected.id} />}
      {selected?.kind === "finding" && selectedFinding && <FindingDetail finding={selectedFinding} />}
      {!selected && <div className="flex-1 pl-4 text-gray-500 text-sm">Select an item to view details.</div>}
    </div>
  )
}
