import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { listConnectors, setConnectorEnabled, type ConnectorOut } from "../api/connectors"
import { LIVE_REFETCH_MS } from "../lib/live"
import { relativeTime, useNow } from "../lib/relativeTime"

function statusLine(c: ConnectorOut, now: number) {
  if (!c.enabled) return "Disabled"
  if (c.consecutive_failures > 0) return `Degraded · ${c.consecutive_failures} failure${c.consecutive_failures === 1 ? "" : "s"}`
  if (c.health === "degraded") return c.last_success_at ? `Degraded · no output for ${relativeTime(c.last_success_at, now).replace(" ago", "")}` : "Degraded · never polled"
  return c.last_success_at ? `Receiving · last output ${relativeTime(c.last_success_at, now)}` : "Waiting for first poll"
}

export function ConnectorList({ canEdit }: { canEdit: boolean }) {
  const queryClient = useQueryClient()
  const now = useNow()
  const { data, isError } = useQuery({ queryKey: ["connectors"], queryFn: listConnectors, refetchInterval: LIVE_REFETCH_MS })
  const toggle = useMutation({
    mutationFn: (c: ConnectorOut) => setConnectorEnabled(c.source, !c.enabled),
    onSettled: () => queryClient.invalidateQueries({ queryKey: ["connectors"] }),
  })

  if (isError) return <p className="text-[12px] text-[#ad4d28] py-3">Couldn&rsquo;t load connector status.</p>
  if (!data) return <p className="text-[12px] text-[#6b7c77] py-3">Loading connectors…</p>

  return (
    <>
      {data.connectors.map((c) => (
        <div key={c.source} className="flex items-center justify-between py-2.5 border-t border-[#e1e8e4] first:border-t-0">
          <div>
            <div className="text-[12px] font-medium text-[#142925]">{c.name}</div>
            <div className={`text-[10px] ${c.enabled && c.health === "degraded" ? "text-[#a86c23]" : "text-[#6b7c77]"}`}>{statusLine(c, now)}</div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={c.enabled}
            aria-label={c.name}
            disabled={!canEdit || toggle.isPending}
            title={canEdit ? undefined : "Only admins can enable or disable connectors"}
            onClick={() => toggle.mutate(c)}
            className={`relative inline-flex h-[18px] w-[30px] items-center rounded-full disabled:opacity-60 ${c.enabled ? "bg-[#147d60]" : "bg-[#d6dfd8]"}`}
          >
            <span className={`inline-block h-[14px] w-[14px] transform rounded-full bg-white transition ${c.enabled ? "translate-x-[14px]" : "translate-x-[2px]"}`} />
          </button>
        </div>
      ))}
    </>
  )
}
