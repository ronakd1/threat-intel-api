import { useState } from "react"
import { Link } from "react-router-dom"
import { useQuery } from "@tanstack/react-query"
import { Search } from "lucide-react"
import { detectIndicatorType } from "../lib/detectIndicatorType"
import { buildIntelNarrative } from "../lib/buildIntelNarrative"
import { getIndicatorFindings, listIndicators, type IndicatorFindingOut, type IndicatorOut } from "../api/indicators"
import { listSources } from "../api/sources"

type PillType = "ipv4" | "domain" | "url" | "hash"

const PILLS: { label: string; type: PillType }[] = [
  { label: "IP", type: "ipv4" },
  { label: "Domain", type: "domain" },
  { label: "URL", type: "url" },
  { label: "Hash", type: "hash" },
]

function pillTypeFor(detected: string): PillType {
  return detected === "ipv6" ? "ipv4" : (detected as PillType)
}

function relativeTime(iso: string) {
  const mins = Math.round((Date.now() - new Date(iso).getTime()) / 60000)
  if (mins < 60) return `${Math.max(mins, 1)}m ago`
  const hours = Math.round(mins / 60)
  if (hours < 24) return `${hours}h ago`
  return `${Math.round(hours / 24)}d ago`
}

function RadarItem({ index, narrative, timestamp }: { index: number; narrative: { category: string; headline: string; excerpt: string }; timestamp: string }) {
  return (
    <div className="bg-white border border-[#e1e8e4] rounded-[10px] px-[21px] py-[21px] flex flex-col gap-2">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <span className="text-[#6b7c77] text-[10px]">{String(index).padStart(2, "0")}</span>
          <span className="bg-[#f4f7f5] text-[#142925] text-[10px] font-medium rounded-[4px] px-[7px] h-[22px] flex items-center">{narrative.category}</span>
        </div>
        <span className="text-[10px] text-[#6b7c77]">Sample bulletin &middot; {timestamp}</span>
      </div>
      <p className="text-[15px] font-semibold text-[#142925]">{narrative.headline}</p>
      <div className="flex items-center justify-between">
        <p className="text-[11px] text-[#6b7c77]">{narrative.excerpt}</p>
        <span className="text-[10px] font-medium text-[#147d60] whitespace-nowrap ml-4">Read briefing &#8599;</span>
      </div>
    </div>
  )
}

export function IntelligencePage() {
  const [query, setQuery] = useState("")
  const [override, setOverride] = useState<PillType | null>(null)

  const activeType = override ?? (query ? pillTypeFor(detectIndicatorType(query)) : null)

  function handleQueryChange(value: string) {
    setQuery(value)
    setOverride(null)
  }

  const findingsQuery = useQuery({
    queryKey: ["intelFindings", "risk"],
    queryFn: () => getIndicatorFindings("risk", 168, 10),
    enabled: query === "",
  })

  const searchQuery = useQuery({
    queryKey: ["intelSearch", activeType, query],
    queryFn: () => listIndicators(activeType ?? undefined, 0, query),
    enabled: query !== "",
  })

  const updatesQuery = useQuery({
    queryKey: ["intelFindings", "new"],
    queryFn: () => getIndicatorFindings("new", 24, 5),
  })

  const sourcesQuery = useQuery({ queryKey: ["sources"], queryFn: listSources })

  const recentSources = (sourcesQuery.data ?? []).filter((s) => {
    if (!s.last_success_at) return false
    return Date.now() - new Date(s.last_success_at).getTime() < 24 * 60 * 60 * 1000
  })

  const findings = findingsQuery.data ?? []
  const [top, ...rest] = findings

  return (
    <div className="px-8 py-[26px] min-h-screen bg-[#f4f7f5]">
      <div className="flex items-center justify-between mb-[14px]">
        <div>
          <h1 className="text-[27px] font-semibold text-[#142925]">Intelligence, in context.</h1>
          <p className="text-[12px] text-[#6b7c77]">The threats that matter to your team, ranked by severity.</p>
        </div>
      </div>

      <div className="flex items-center gap-7 border-b border-[#e1e8e4] pb-3 mb-5 text-[13px]">
        <span className="text-[#147d60] font-semibold">News</span>
        <Link to="/indicators" className="text-[#6b7c77]">Indicators</Link>
        <span className="text-[#c7d3cb]">|</span>
        <span className="text-[10px] text-[#6b7c77]">Includes indicator-derived intelligence &middot; refreshes daily</span>
      </div>

      <div className="flex items-center gap-2.5 bg-white border border-[#e1e8e4] rounded-[6px] h-[35px] px-3 mb-3 max-w-[460px]">
        <Search size={15} className="text-[#6b7c77]" />
        <input
          className="flex-1 text-[12px] outline-none"
          placeholder="Search IOC value..."
          value={query}
          onChange={(e) => handleQueryChange(e.target.value)}
        />
      </div>

      <div className="flex gap-2 mb-6">
        {PILLS.map((pill) => (
          <button
            key={pill.type}
            type="button"
            aria-pressed={activeType === pill.type}
            onClick={() => setOverride(pill.type)}
            className={`px-3 h-[30px] rounded-[6px] text-[11px] font-medium ${
              activeType === pill.type ? "bg-[#147d60] text-white" : "bg-white border border-[#e1e8e4] text-[#142925]"
            }`}
          >
            {pill.label}
          </button>
        ))}
      </div>

      <div className="flex gap-4 items-start">
        <div className="flex-1 flex flex-col gap-4 min-w-0">
          {query === "" ? (
            <>
              <h2 className="text-[16px] font-semibold text-[#142925]">Recommended Intelligence</h2>

              {top && (
                <div className="bg-[#123d31] rounded-[10px] px-6 py-[22px] flex flex-col gap-3.5">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2.5">
                      <span className="bg-[#2c604d] text-[#dff8e9] text-[10px] font-medium rounded-[4px] px-[7px] h-[22px] flex items-center">HIGH RELEVANCE</span>
                      <span className="text-[#abd0bc] text-[10px] font-medium">{buildIntelNarrative(top).category}</span>
                    </div>
                    <span className="text-[#abd0bc] text-[10px]">Sample bulletin &middot; {relativeTime(top.last_seen)}</span>
                  </div>
                  <p className="text-[22px] font-semibold text-white leading-snug">{buildIntelNarrative(top).headline}</p>
                  <p className="text-[12px] text-[#bfd5c9]">{buildIntelNarrative(top).excerpt}</p>
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-[9px] font-semibold text-[#8dd5af]">SOURCE PROVENANCE</p>
                      <p className="text-[11px] text-[#e6f1eb]">{top.latest_source ?? "Multiple threat feeds"}</p>
                    </div>
                    <span className="bg-[#d8f3e3] text-[#123d31] text-[11px] font-semibold rounded-[5px] px-3 py-2">Read briefing &#8599;</span>
                  </div>
                </div>
              )}

              {rest.length > 0 && (
                <>
                  <h3 className="text-[13px] font-semibold text-[#142925]">More on your radar</h3>
                  {rest.map((finding: IndicatorFindingOut, i: number) => (
                    <RadarItem key={finding.id} index={i + 2} narrative={buildIntelNarrative(finding)} timestamp={relativeTime(finding.last_seen)} />
                  ))}
                </>
              )}

              <div className="bg-white border border-[#e1e8e4] rounded-[10px] px-[21px] py-[21px] opacity-50">
                <span className="text-[10px] text-[#6b7c77]">Vulnerability &middot; source: not yet connected</span>
                <p className="text-[15px] font-semibold text-[#142925] mt-1">Example: vendor advisory card (future source)</p>
                <p className="text-[11px] text-[#6b7c77] mt-1">Once a CVE/vendor-advisory feed is connected, reports like this appear here too.</p>
              </div>
            </>
          ) : (
            <>
              <h2 className="text-[16px] font-semibold text-[#142925]">Search results</h2>
              {searchQuery.data && searchQuery.data.length === 0 && <p className="text-[12px] text-[#6b7c77]">No matches found.</p>}
              {searchQuery.data?.map((indicator: IndicatorOut, i: number) => (
                <RadarItem key={indicator.id} index={i + 1} narrative={buildIntelNarrative(indicator)} timestamp={relativeTime(indicator.last_seen)} />
              ))}
            </>
          )}
        </div>

        <div className="w-[340px] flex-shrink-0 bg-white border border-[#e1e8e4] rounded-[10px] p-5">
          <div className="flex items-center justify-between mb-1">
            <h2 className="text-[16px] font-semibold text-[#142925]">The wider picture</h2>
            <span className="bg-[#f4f7f5] text-[#142925] text-[10px] font-medium rounded-[4px] px-[7px] h-[22px] flex items-center">Recent</span>
          </div>
          <p className="text-[11px] text-[#6b7c77] mb-4">New indicators and feed activity across your sources.</p>

          <div className="flex flex-col gap-3">
            {updatesQuery.data?.map((finding: IndicatorFindingOut) => (
              <div key={`finding-${finding.id}`} className="border-t border-[#e1e8e4] pt-3 first:border-t-0 first:pt-0">
                <div className="text-[9px] font-semibold text-[#6b7c77] mb-1">NEW INDICATOR</div>
                <p className="text-[12px] text-[#142925] leading-snug">New indicator: {finding.canonical_value}</p>
                <p className="text-[10px] text-[#6b7c77] mt-1">{relativeTime(finding.last_seen)}</p>
              </div>
            ))}
            {recentSources.map((source) => (
              <div key={`source-${source.id}`} className="border-t border-[#e1e8e4] pt-3 first:border-t-0 first:pt-0">
                <div className="text-[9px] font-semibold text-[#6b7c77] mb-1">SOURCE REFRESH</div>
                <p className="text-[12px] text-[#142925] leading-snug">Daily refresh completed: {source.name}</p>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}
