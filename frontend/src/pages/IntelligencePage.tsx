import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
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

function IntelCard({ narrative, muted = false }: { narrative: { category: string; headline: string; excerpt: string }; muted?: boolean }) {
  return (
    <div className={`border rounded p-3 mb-2 dark:border-slate-700 dark:bg-slate-900 ${muted ? "opacity-50" : ""}`}>
      <div className="text-xs text-gray-500 dark:text-slate-400">{narrative.category}</div>
      <div className="font-semibold">{narrative.headline}</div>
      <div className="text-sm">{narrative.excerpt}</div>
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

  return (
    <div className="p-6 dark:text-slate-100">
      <h1 className="text-xl font-semibold mb-1">Intelligence</h1>
      <p className="text-sm text-gray-500 dark:text-slate-400 mb-4">
        Aggregated from multiple research sources · refreshes daily · feeds Indicators &amp; Observations
      </p>

      <input
        className="w-full border rounded px-2 py-1 mb-2 dark:bg-slate-900 dark:border-slate-700 dark:text-slate-100"
        placeholder="Search IOC value..."
        value={query}
        onChange={(e) => handleQueryChange(e.target.value)}
      />

      <div className="flex gap-2 mb-6">
        {PILLS.map((pill) => (
          <button
            key={pill.type}
            type="button"
            aria-pressed={activeType === pill.type}
            onClick={() => setOverride(pill.type)}
            className={`px-2 py-1 rounded border text-sm dark:border-slate-700 ${activeType === pill.type ? "bg-slate-700 text-white" : "dark:bg-slate-900"}`}
          >
            {pill.label}
          </button>
        ))}
        <span className="px-2 py-1 rounded border text-sm text-gray-400 dark:border-slate-800 dark:text-slate-600">Threat profile</span>
      </div>

      <div className="flex gap-6">
        <div className="flex-1">
          {query === "" ? (
            <>
              <h2 className="text-lg font-semibold mb-2">Recommended Intelligence</h2>
              {findingsQuery.data?.map((finding: IndicatorFindingOut) => (
                <IntelCard key={finding.id} narrative={buildIntelNarrative(finding)} />
              ))}
              <IntelCard
                muted
                narrative={{
                  category: "Vulnerability · source: not yet connected",
                  headline: "Example: vendor advisory card (future source)",
                  excerpt: "Once a CVE/vendor-advisory feed is connected, reports like this appear here too.",
                }}
              />
            </>
          ) : (
            <>
              <h2 className="text-lg font-semibold mb-2">Search results</h2>
              {searchQuery.data && searchQuery.data.length === 0 && <p>No matches found.</p>}
              {searchQuery.data?.map((indicator: IndicatorOut) => (
                <IntelCard key={indicator.id} narrative={buildIntelNarrative(indicator)} />
              ))}
            </>
          )}
        </div>

        <div className="w-64 flex-shrink-0">
          <h2 className="text-lg font-semibold mb-2">Intel updates</h2>
          {updatesQuery.data?.map((finding: IndicatorFindingOut) => (
            <div key={`finding-${finding.id}`} className="text-sm border-b py-2 dark:border-slate-800">
              New indicator: {finding.canonical_value}
            </div>
          ))}
          {recentSources.map((source) => (
            <div key={`source-${source.id}`} className="text-sm border-b py-2 dark:border-slate-800">
              Daily refresh completed: {source.name}
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
