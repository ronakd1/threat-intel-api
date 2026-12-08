import { useQuery } from "@tanstack/react-query"
import { getEvent, type RawEventOut } from "../api/events"

// syslog stays the exact line the device sent; JSON payloads are pretty-printed
function rawLogText(raw: RawEventOut) {
  return typeof raw.payload.syslog === "string" ? raw.payload.syslog : JSON.stringify(raw.payload, null, 2)
}

// normalized fields, vendor attributes, then the raw log as supporting evidence at the bottom
export function EventDetail({ eventId }: { eventId: number }) {
  const { data: detail, error } = useQuery({ queryKey: ["event", eventId], queryFn: () => getEvent(eventId) })

  if (error) return <p className="text-red-600">{error instanceof Error ? error.message : "failed to load event"}</p>
  if (!detail) return <p className="text-gray-500">Loading event…</p>
  return (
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
        <pre data-testid="raw-log" className="font-mono text-[11px] whitespace-pre overflow-x-auto bg-white text-gray-900 dark:bg-slate-950 dark:text-slate-200 border dark:border-slate-700 rounded p-2">{rawLogText(detail.raw)}</pre>
      </div>
    </div>
  )
}
