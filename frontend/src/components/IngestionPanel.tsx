import type { Health } from "../api/connectors"
import type { IngestionOut } from "../api/stats"
import { relativeTime } from "../lib/relativeTime"

const HEALTH_BADGE: Record<Health, { label: string; className: string }> = {
  healthy: { label: "Healthy", className: "bg-[#e7f4ed] text-[#147d60]" },
  degraded: { label: "Degraded", className: "bg-[#fbf0e0] text-[#a86c23]" },
  disabled: { label: "Disabled", className: "bg-[#eef1ef] text-[#6b7c77]" },
}

function hourLabel(iso: string, hours: number) {
  const d = new Date(iso)
  return hours > 24
    ? d.toLocaleDateString(undefined, { month: "short", day: "numeric" })
    : d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })
}

export function IngestionPanel({ ingestion, overall, enabledRules, now }: { ingestion?: IngestionOut; overall?: Health; enabledRules?: number; now: number }) {
  const totals = (ingestion?.buckets ?? []).map((b) => b.counts.ad + b.counts.defender + b.counts.meraki + b.counts.meraki_syslog)
  const max = Math.max(1, ...totals)
  const buckets = ingestion?.buckets ?? []
  const badge = overall ? HEALTH_BADGE[overall] : null

  return (
    <section className="bg-white border border-[#e1e8e4] rounded-[10px] p-5 w-[34%] flex flex-col gap-4">
      <div className="flex items-center justify-between">
        <h2 className="text-[14px] font-semibold text-[#142925]">Event ingestion</h2>
        {badge && <span className={`${badge.className} text-[10px] font-medium rounded-[4px] px-[7px] py-1`}>{badge.label}</span>}
      </div>
      <div className="flex items-baseline gap-2">
        <span className="text-[29px] font-semibold text-[#142925]">{ingestion ? ingestion.total.toLocaleString() : "—"}</span>
        <span className="text-[10px] text-[#6b7c77]">events / {ingestion?.hours === 168 ? "7d" : "24h"}</span>
      </div>
      <div className={`flex items-end h-[126px] ${totals.length > 24 ? "gap-px" : "gap-[5px]"}`}>
        {totals.map((v, i) => (
          <div
            key={buckets[i].hour}
            data-testid="ingestion-bar"
            title={`${new Date(buckets[i].hour).toLocaleString()} · ${v.toLocaleString()} events`}
            className={`flex-1 rounded-[2px] ${i === totals.length - 1 ? "bg-[#147d60]" : "bg-[#74b79a]"}`}
            style={{ height: `${Math.max(v > 0 ? 2 : 0, (v / max) * 100)}%` }}
          />
        ))}
      </div>
      {buckets.length > 0 && (
        <div className="flex items-center justify-between text-[9px] text-[#6b7c77]">
          <span>{hourLabel(buckets[0].hour, buckets.length)}</span>
          <span>{hourLabel(buckets[Math.floor(buckets.length / 2)].hour, buckets.length)}</span>
          <span>{hourLabel(buckets[buckets.length - 1].hour, buckets.length)}</span>
        </div>
      )}
      <div className="flex items-center justify-between text-[10px]">
        <span className="text-[#6b7c77]">{ingestion?.last_event_at ? `Last received ${relativeTime(ingestion.last_event_at, now)}` : "No events yet"}</span>
        {enabledRules !== undefined && <span className="text-[#147d60] font-medium">{enabledRules} rules enabled</span>}
      </div>
    </section>
  )
}
