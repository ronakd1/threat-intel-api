import { useState } from "react"
import { Link, useSearchParams } from "react-router-dom"
import { useQuery } from "@tanstack/react-query"
import { listEvents, type EventOut } from "../api/events"
import { EventDetail } from "../components/EventDetail"
import { LIVE_REFETCH_MS } from "../lib/live"

const SEVERITY_CLASS: Record<string, string> = {
  low: "text-gray-500",
  medium: "text-amber-600",
  high: "text-red-600",
}

const PAGE_SIZE = 50

function EventRow({ event }: { event: EventOut }) {
  const [expanded, setExpanded] = useState(false)

  return (
    <>
      <tr className="border-b dark:border-slate-800 cursor-pointer" onClick={() => setExpanded((v) => !v)}>
        <td className="px-2 py-1">{event.event_time}</td>
        <td className="px-2 py-1">{event.hostname ?? event.identity_id ?? "-"}</td>
        <td className="px-2 py-1">{event.outcome}</td>
        <td className={`px-2 py-1 ${SEVERITY_CLASS[event.severity] ?? ""}`}>{event.severity}</td>
        <td className="px-2 py-1">
          {event.finding_id && <Link to="/alerts" onClick={(e) => e.stopPropagation()}>Open in Investigate</Link>}
        </td>
      </tr>
      {expanded && (
        <tr className="border-b dark:border-slate-800">
          <td colSpan={5} className="px-4 py-3 bg-gray-50 dark:bg-slate-900 text-xs">
            <EventDetail eventId={event.id} />
          </td>
        </tr>
      )}
    </>
  )
}

const SOURCES = [
  { value: "", label: "All" },
  { value: "ad", label: "Active Directory" },
  { value: "defender", label: "Windows Defender" },
  { value: "meraki", label: "Cisco Meraki" },
  { value: "meraki_syslog", label: "Cisco Meraki syslog" },
]

export function LogsPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const q = searchParams.get("q") ?? ""
  const [severity, setSeverity] = useState("")
  const [source, setSource] = useState("")
  const [offset, setOffset] = useState(0)
  const filters = { ...(severity ? { severity } : {}), ...(source ? { source } : {}), ...(q ? { q } : {}), offset }
  // only the newest page follows the live stream; older pages hold still while you read them
  const { data, error, isPending } = useQuery({
    queryKey: ["events", filters],
    queryFn: () => listEvents(filters),
    refetchInterval: offset === 0 ? LIVE_REFETCH_MS : false,
  })

  function handleSeverityChange(value: string) {
    setSeverity(value)
    setOffset(0)
  }

  function handleSourceChange(value: string) {
    setSource(value)
    setOffset(0)
  }

  function clearSearch() {
    setSearchParams({})
    setOffset(0)
  }

  return (
    <div className="p-6 dark:text-slate-100">
      <h1 className="text-xl font-semibold mb-4">Events</h1>

      <div className="flex gap-4 items-end mb-4">
        <div>
          <label htmlFor="severity-filter" className="block text-sm mb-1">Severity</label>
          <select
            id="severity-filter"
            className="border rounded px-2 py-1 dark:bg-slate-900 dark:border-slate-700"
            value={severity}
            onChange={(e) => handleSeverityChange(e.target.value)}
          >
            <option value="">All</option>
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
          </select>
        </div>
        <div>
          <label htmlFor="source-filter" className="block text-sm mb-1">Source</label>
          <select
            id="source-filter"
            className="border rounded px-2 py-1 dark:bg-slate-900 dark:border-slate-700"
            value={source}
            onChange={(e) => handleSourceChange(e.target.value)}
          >
            {SOURCES.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
          </select>
        </div>
        {q && (
          <span className="inline-flex items-center gap-1.5 border rounded-full px-2.5 py-1 text-sm dark:border-slate-700">
            <span className="text-gray-500">Host or user</span>
            <span>{q}</span>
            <button type="button" aria-label={`Clear search ${q}`} onClick={clearSearch} className="text-gray-500 hover:text-gray-900">×</button>
          </span>
        )}
      </div>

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
              <EventRow key={event.id} event={event} />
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
