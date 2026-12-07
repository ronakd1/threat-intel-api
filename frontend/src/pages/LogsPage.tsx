import { useState } from "react"
import { Link } from "react-router-dom"
import { useQuery } from "@tanstack/react-query"
import { listEvents, getEvent, type EventOut, type RawEventOut } from "../api/events"

const SEVERITY_CLASS: Record<string, string> = {
  low: "text-gray-500",
  medium: "text-amber-600",
  high: "text-red-600",
}

const PAGE_SIZE = 50

// syslog stays the exact line the device sent; JSON payloads are pretty-printed
function rawLogText(raw: RawEventOut) {
  return typeof raw.payload.syslog === "string" ? raw.payload.syslog : JSON.stringify(raw.payload, null, 2)
}

function EventRow({ event }: { event: EventOut }) {
  const [expanded, setExpanded] = useState(false)
  const { data: detail, error } = useQuery({
    queryKey: ["event", event.id],
    queryFn: () => getEvent(event.id),
    enabled: expanded,
  })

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
            {error && <p className="text-red-600">{error instanceof Error ? error.message : "failed to load event"}</p>}
            {detail && (
              <div className="space-y-3">
                <div className="flex flex-wrap gap-x-6 gap-y-1">
                  <span><span className="text-gray-500">Source</span> {detail.source} · {detail.raw.event_type}</span>
                  <span><span className="text-gray-500">Category</span> {detail.category} / {detail.action}</span>
                  <span><span className="text-gray-500">Host</span> {detail.hostname ?? "-"}</span>
                  <span><span className="text-gray-500">Flow</span> {detail.src_ip ?? "-"} → {detail.dst_ip ?? "-"}</span>
                </div>
                {Object.keys(detail.attributes).length > 0 && (
                  <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-0.5">
                    {Object.entries(detail.attributes).map(([key, value]) => (
                      <div key={key} className="contents">
                        <dt className="text-gray-500 font-mono">{key}</dt>
                        <dd className="font-mono break-all">{typeof value === "string" ? value : JSON.stringify(value)}</dd>
                      </div>
                    ))}
                  </dl>
                )}
                <div>
                  <div className="text-gray-500 mb-1">Raw log</div>
                  <pre data-testid="raw-log" className="font-mono text-[11px] whitespace-pre overflow-x-auto bg-white dark:bg-slate-950 border dark:border-slate-700 rounded p-2">{rawLogText(detail.raw)}</pre>
                </div>
              </div>
            )}
          </td>
        </tr>
      )}
    </>
  )
}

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
