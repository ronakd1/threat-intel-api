import { Fragment, useState } from "react"
import { Link } from "react-router-dom"
import type { EventOut } from "../api/events"
import { EventDetail } from "./EventDetail"

// a click on a retained event opens its fields and raw log underneath
export function EvidenceTable({ ids, events }: { ids: number[]; events: EventOut[] }) {
  const [open, setOpen] = useState<number | null>(null)
  const byId = new Map(events.map((e) => [e.id, e]))
  return (
    <table className="w-full text-[10px]">
      <thead>
        <tr className="text-[#6b7c77] text-left">
          <th className="font-normal pb-1.5">TIME</th>
          <th className="font-normal pb-1.5">EVENT</th>
          <th className="font-normal pb-1.5">ACTIVITY</th>
          <th className="font-normal pb-1.5">OUTCOME</th>
        </tr>
      </thead>
      <tbody>
        {ids.map((id) => {
          const e = byId.get(id)
          if (!e) {
            return (
              <tr key={id} className="border-t border-[#e1e8e4]">
                <td className="py-1.5 text-[#6b7c77]" colSpan={4}>
                  <span className="mr-2">#{id}</span>
                  <span>Event no longer retained (7-day retention)</span>
                </td>
              </tr>
            )
          }
          const where = e.hostname ?? e.src_ip
          return (
            <Fragment key={id}>
              <tr className="border-t border-[#e1e8e4] cursor-pointer hover:bg-[#f7faf8]" aria-expanded={open === id} onClick={() => setOpen(open === id ? null : id)}>
                <td className="py-1.5 text-[#142925]">{new Date(e.event_time).toLocaleString()}</td>
                <td className="py-1.5 text-[#142925]">{e.source} · {e.action}</td>
                <td className="py-1.5 text-[#142925]">
                  {e.category}
                  {where && <> &middot; <Link to={`/events?q=${encodeURIComponent(where)}`} onClick={(ev) => ev.stopPropagation()} className="hover:underline">{where}</Link></>}
                </td>
                <td className={`py-1.5 ${e.outcome === "success" || e.outcome === "allowed" ? "text-[#147d60]" : "text-[#ae4e2b]"}`}>{e.outcome}</td>
              </tr>
              {open === id && (
                <tr>
                  <td colSpan={4} className="py-2 px-2 bg-[#f7faf8] text-[11px]">
                    <EventDetail eventId={id} />
                  </td>
                </tr>
              )}
            </Fragment>
          )
        })}
      </tbody>
    </table>
  )
}
