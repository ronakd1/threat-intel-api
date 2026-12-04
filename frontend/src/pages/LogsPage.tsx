import { useState } from "react"
import { Link } from "react-router-dom"
import { useQuery } from "@tanstack/react-query"
import { listEvents } from "../api/events"

const SEVERITY_CLASS: Record<string, string> = {
  low: "text-gray-500",
  medium: "text-amber-600",
  high: "text-red-600",
}

const PAGE_SIZE = 50

export function LogsPage() {
  const [severity, setSeverity] = useState("")
  const [offset, setOffset] = useState(0)
  const { data, error, isPending } = useQuery({
    queryKey: ["events", severity, offset],
    queryFn: () => listEvents({ ...(severity ? { severity } : {}), offset }),
  })

  function handleSeverityChange(value: string) {
    setSeverity(value)
    setOffset(0)
  }

  return (
    <div className="p-6 dark:text-slate-100">
      <h1 className="text-xl font-semibold mb-4">Logs</h1>

      <label htmlFor="severity-filter" className="block text-sm mb-1">Severity</label>
      <select
        id="severity-filter"
        className="mb-4 border rounded px-2 py-1 dark:bg-slate-900 dark:border-slate-700"
        value={severity}
        onChange={(e) => handleSeverityChange(e.target.value)}
      >
        <option value="">All</option>
        <option value="low">Low</option>
        <option value="medium">Medium</option>
        <option value="high">High</option>
      </select>

      {isPending && <p>Loading...</p>}
      {error && <p className="text-red-600">{error instanceof Error ? error.message : "failed to load events"}</p>}
      {data && data.length === 0 && <p>No events found.</p>}

      {data && data.length > 0 && (
        <table className="w-full border-collapse">
          <thead>
            <tr>
              <th className="text-left border-b px-2 py-1 dark:border-slate-700">Time</th>
              <th className="text-left border-b px-2 py-1 dark:border-slate-700">Host / Identity</th>
              <th className="text-left border-b px-2 py-1 dark:border-slate-700">Outcome</th>
              <th className="text-left border-b px-2 py-1 dark:border-slate-700">Severity</th>
              <th className="text-left border-b px-2 py-1 dark:border-slate-700"></th>
            </tr>
          </thead>
          <tbody>
            {data.map((event) => (
              <tr key={event.id} className="border-b dark:border-slate-800">
                <td className="px-2 py-1">{event.event_time}</td>
                <td className="px-2 py-1">{event.hostname ?? event.identity_id ?? "-"}</td>
                <td className="px-2 py-1">{event.outcome}</td>
                <td className={`px-2 py-1 ${SEVERITY_CLASS[event.severity] ?? ""}`}>{event.severity}</td>
                <td className="px-2 py-1">
                  {event.finding_id && <Link to="/alerts">Open in Investigate</Link>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <div className="mt-4 flex gap-2">
        <button
          className="border rounded px-2 py-1 disabled:opacity-50 dark:border-slate-700"
          disabled={offset === 0}
          onClick={() => setOffset(offset - PAGE_SIZE)}
        >
          Previous
        </button>
        <button
          className="border rounded px-2 py-1 disabled:opacity-50 dark:border-slate-700"
          disabled={!data || data.length < PAGE_SIZE}
          onClick={() => setOffset(offset + PAGE_SIZE)}
        >
          Next
        </button>
      </div>
    </div>
  )
}
