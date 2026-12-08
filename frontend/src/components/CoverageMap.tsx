import { useMemo } from "react"
import { COVERAGE_GRID } from "../lib/coverageGrid"
import { LEVEL_COLOR, coverageLevels } from "../lib/coverageLevels"

export function CoverageMap({ countries }: { countries: Record<string, number> }) {
  const levels = useMemo(() => coverageLevels(countries), [countries])
  return (
    <svg viewBox="0 0 720 202" className="w-full h-auto" role="img" aria-label="Threat intelligence IP indicators by country">
      {COVERAGE_GRID.map(([x, y, iso2]) => {
        const count = countries[iso2] ?? 0
        return (
          <circle key={`${x},${y}`} cx={x} cy={y} r={1.75} data-country={iso2} fill={LEVEL_COLOR[levels[iso2] ?? 0]}>
            <title>{`${iso2}: ${count.toLocaleString()} indicator${count === 1 ? "" : "s"}`}</title>
          </circle>
        )
      })}
    </svg>
  )
}
