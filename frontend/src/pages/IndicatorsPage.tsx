import { useState } from "react"
import { Link, useParams, useSearchParams } from "react-router-dom"
import { useQuery } from "@tanstack/react-query"
import { Search } from "lucide-react"
import { listIndicators, getIndicator, type IndicatorOut } from "../api/indicators"
import { severityBadge, severityFromRiskScore } from "../lib/severity"

const PAGE_SIZE = 50

const TYPE_PILLS: { label: string; value: string }[] = [
  { label: "All types", value: "" },
  { label: "IP address", value: "ipv4" },
  { label: "URL", value: "url" },
  { label: "Domain", value: "domain" },
  { label: "Hash", value: "hash" },
]

function formatRelative(iso: string) {
  const diffMs = Date.now() - new Date(iso).getTime()
  const mins = Math.round(diffMs / 60000)
  if (mins < 1) return "just now"
  if (mins < 60) return `${mins}m ago`
  const hours = Math.round(mins / 60)
  if (hours < 24) return `${hours}h ago`
  return `${Math.round(hours / 24)}d ago`
}

function DetailPanel({ indicatorId }: { indicatorId: number }) {
  const { data: indicator } = useQuery({ queryKey: ["indicator", indicatorId], queryFn: () => getIndicator(indicatorId) })

  async function handleCopy() {
    if (!indicator) return
    try {
      await navigator.clipboard.writeText(indicator.canonical_value)
    } catch {
      // clipboard unavailable; nothing to recover from
    }
  }

  if (!indicator) {
    return <div className="bg-white border border-[#e1e8e4] rounded-[10px] w-[400px] flex-shrink-0 sticky top-[90px] p-5 text-[#6b7c77] text-[12px]">Loading&hellip;</div>
  }

  const badge = severityBadge(severityFromRiskScore(indicator.risk_score))
  const latest = indicator.observations[0]

  return (
    <div className="bg-white border border-[#e1e8e4] rounded-[10px] w-[400px] flex-shrink-0 sticky top-[90px] p-5 flex flex-col gap-4">
      <div className="flex items-center justify-between">
        <span className="text-[10px] font-semibold text-[#6b7c77] tracking-wide">INDICATOR DETAILS</span>
        <Link to={`/indicators/${indicator.id}`} className="text-[#6b7c77]" aria-label="Open permalink">
          &#8599;
        </Link>
      </div>

      <div>
        <h2 className="text-[22px] font-semibold text-[#142925] break-all">{indicator.canonical_value}</h2>
        <p className="text-[11px] text-[#6b7c77]">{indicator.type.toUpperCase()}</p>
      </div>

      <div className={`${badge.bg} rounded-[8px] p-3.5 flex items-center gap-4`}>
        <span className={`${badge.text} text-[32px] font-semibold`}>{indicator.risk_score ?? "—"}</span>
        <div>
          <div className={`${badge.text} text-[14px] font-semibold`}>{badge.label} risk</div>
          <div className="text-[11px] text-[#6b7c77]">
            {latest ? `${latest.verdict} · ${indicator.observations.length} source reports` : "No observations recorded"}
          </div>
        </div>
      </div>

      {indicator.observations.length > 1 && (
        <div className="bg-[#f4f7f5] rounded-[6px] p-3">
          <p className="text-[12px] font-medium text-[#142925]">Reported by multiple independent sources</p>
          <p className="text-[11px] text-[#6b7c77] mt-1">Review the source provenance below before taking action.</p>
        </div>
      )}

      <div className="flex items-center justify-between text-[11px]">
        <div>
          <div className="text-[9px] text-[#6b7c77]">FIRST SEEN</div>
          <div className="text-[#142925]">{new Date(indicator.first_seen).toLocaleString()}</div>
        </div>
        <div>
          <div className="text-[9px] text-[#6b7c77]">LAST SEEN</div>
          <div className="text-[#142925]">{new Date(indicator.last_seen).toLocaleString()}</div>
        </div>
      </div>

      <div>
        <div className="flex items-center justify-between mb-2">
          <h3 className="text-[12px] font-semibold text-[#142925]">Source provenance</h3>
          <span className="text-[10px] text-[#6b7c77]">{indicator.observations.length} observations</span>
        </div>
        <div className="flex flex-col gap-2">
          {indicator.observations.map((o, i) => (
            <div key={i} className="flex items-center justify-between border-t border-[#e1e8e4] pt-2 first:border-t-0 first:pt-0">
              <div>
                <div className="text-[12px] font-medium text-[#142925]">{o.source}</div>
                <div className="text-[10px] text-[#6b7c77]">{o.verdict}{o.confidence != null ? ` · ${Math.round(o.confidence * 100)}% confidence` : ""}</div>
              </div>
            </div>
          ))}
          {indicator.observations.length === 0 && <p className="text-[11px] text-[#6b7c77]">No observations recorded.</p>}
        </div>
      </div>

      <div className="flex gap-2 pt-1">
        <Link to="/events" className="bg-[#147d60] text-white text-[11px] font-medium rounded-[5px] px-3 py-[7px] text-center flex-1">
          View related events
        </Link>
        <button onClick={handleCopy} className="border border-[#e1e8e4] text-[#142925] text-[11px] font-medium rounded-[5px] px-3 py-[7px] flex-1">
          Copy indicator
        </button>
      </div>
    </div>
  )
}

export function IndicatorsPage({ initialSelectedId }: { initialSelectedId?: number } = {}) {
  const [searchParams] = useSearchParams()
  const urlQuery = searchParams.get("q") ?? ""
  const [type, setType] = useState<string>("")
  const [offset, setOffset] = useState(0)
  const [queryInput, setQueryInput] = useState(urlQuery)
  const [submittedQuery, setSubmittedQuery] = useState(urlQuery)
  const [lastUrlQuery, setLastUrlQuery] = useState(urlQuery)
  const [selectedId, setSelectedId] = useState<number | undefined>(initialSelectedId)

  // a new topbar search while already on this page
  if (urlQuery !== lastUrlQuery) {
    setLastUrlQuery(urlQuery)
    setQueryInput(urlQuery)
    setSubmittedQuery(urlQuery)
    setOffset(0)
    setSelectedId(undefined)
  }

  const { data, error, isPending } = useQuery({
    queryKey: ["indicators", type, offset, submittedQuery],
    queryFn: () => listIndicators(type || undefined, offset, submittedQuery || undefined),
  })

  const effectiveSelectedId = selectedId ?? data?.[0]?.id

  function handleTypeChange(value: string) {
    setType(value)
    setOffset(0)
  }

  function handleSearchSubmit() {
    setSubmittedQuery(queryInput)
    setOffset(0)
  }

  return (
    <div className="px-8 py-[26px] min-h-screen bg-[#f4f7f5]">
      <div className="flex items-center justify-between mb-[26px]">
        <div>
          <h1 className="text-[27px] font-semibold text-[#142925]">Indicator explorer</h1>
          <p className="text-[12px] text-[#6b7c77]">Search, validate, and investigate indicators across five trusted feeds.</p>
        </div>
        <button className="bg-white border border-[#e1e8e4] rounded-[6px] px-3.5 py-2 text-[11px] font-medium text-[#142925]">
          Export results &#8599;
        </button>
      </div>

      <div className="flex gap-2.5 mb-4">
        <div className="flex-1 bg-white border border-[#e1e8e4] rounded-[6px] h-[35px] flex items-center gap-2.5 px-3">
          <Search size={15} className="text-[#6b7c77]" />
          <input
            value={queryInput}
            onChange={(e) => setQueryInput(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && handleSearchSubmit()}
            placeholder="Search any IP address, URL, domain, or file hash…"
            className="flex-1 text-[12px] outline-none"
          />
        </div>
        <button onClick={handleSearchSubmit} className="bg-[#147d60] text-white text-[12px] font-medium rounded-[6px] px-4">
          Search indicators
        </button>
      </div>

      <div className="flex gap-2 mb-5">
        {TYPE_PILLS.map((pill) => (
          <button
            key={pill.value}
            type="button"
            aria-pressed={type === pill.value}
            onClick={() => handleTypeChange(pill.value)}
            className={`h-[30px] px-3 rounded-[6px] text-[11px] font-medium ${
              type === pill.value ? "bg-[#147d60] text-white" : "bg-white border border-[#e1e8e4] text-[#142925]"
            }`}
          >
            {pill.label}
          </button>
        ))}
      </div>

      {isPending && <p className="text-[#6b7c77] text-[12px]">Loading...</p>}
      {error && <p className="text-[#ae4e2b] text-[12px]">{error instanceof Error ? error.message : "failed to load indicators"}</p>}

      {data && (
        <div className="flex gap-4 items-start">
          <div className="bg-white border border-[#e1e8e4] rounded-[10px] flex-1 min-w-0">
            <div className="flex items-center justify-between px-5 py-4">
              <h2 className="text-[16px] font-semibold text-[#142925]">Indicators</h2>
              <span className="text-[11px] text-[#6b7c77]">{data.length} results · Highest risk first</span>
            </div>

            {data.length === 0 && <p className="px-5 pb-5 text-[#6b7c77] text-[12px]">No indicators found.</p>}

            {data.length > 0 && (
              <table className="w-full">
                <thead>
                  <tr className="border-t border-[#e1e8e4] text-[10px] text-[#6b7c77] text-left">
                    <th className="font-medium px-5 py-2.5">INDICATOR / TYPE</th>
                    <th className="font-medium py-2.5">RISK</th>
                    <th className="font-medium py-2.5">LAST SEEN</th>
                  </tr>
                </thead>
                <tbody>
                  {data.map((indicator: IndicatorOut) => {
                    const badge = severityBadge(severityFromRiskScore(indicator.risk_score))
                    const selected = effectiveSelectedId === indicator.id
                    return (
                      <tr
                        key={indicator.id}
                        onClick={() => setSelectedId(indicator.id)}
                        className={`border-t border-[#e1e8e4] cursor-pointer ${selected ? "bg-[#edf6ef]" : "bg-white"}`}
                      >
                        <td className="px-5 py-3.5">
                          <div className={`text-[11px] font-medium ${selected ? "text-[#147d60]" : "text-[#142925]"}`}>{indicator.canonical_value}</div>
                          <div className="text-[9px] text-[#6b7c77]">{indicator.type}</div>
                        </td>
                        <td className="py-3.5">
                          <span className={`${badge.bg} ${badge.text} text-[10px] font-medium rounded-[4px] px-[7px] h-[22px] inline-flex items-center`}>
                            {indicator.risk_score ?? "—"}
                          </span>
                        </td>
                        <td className="py-3.5 text-[10px] text-[#6b7c77]">{formatRelative(indicator.last_seen)}</td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            )}

            <div className="flex items-center justify-between px-5 py-3 border-t border-[#e1e8e4]">
              <span className="text-[11px] text-[#6b7c77]">
                Showing {data.length === 0 ? 0 : offset + 1}&ndash;{offset + data.length}
              </span>
              <div className="flex gap-2">
                <button
                  className="text-[11px] text-[#142925] disabled:opacity-40"
                  disabled={offset === 0}
                  onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                >
                  &lsaquo; Previous
                </button>
                <button
                  className="text-[11px] text-[#142925] disabled:opacity-40"
                  disabled={data.length < PAGE_SIZE}
                  onClick={() => setOffset(offset + PAGE_SIZE)}
                >
                  Next &rsaquo;
                </button>
              </div>
            </div>
          </div>

          {effectiveSelectedId != null && <DetailPanel indicatorId={effectiveSelectedId} />}
        </div>
      )}
    </div>
  )
}

export function IndicatorDetailRoute() {
  const { id } = useParams<{ id: string }>()
  return <IndicatorsPage initialSelectedId={Number(id)} />
}
