import { COVERAGE_POINTS } from "../lib/coverageMapData"

const LEVEL_COLOR: Record<0 | 1 | 2 | 3, string> = {
  0: "#d6dfd8",
  1: "#acceb8",
  2: "#74ad8b",
  3: "#248460",
}

export function CoverageMap() {
  return (
    <svg viewBox="0 0 720 202" className="w-full h-auto" role="img" aria-label="Illustrative threat intelligence feed coverage by region">
      {COVERAGE_POINTS.map(([xPct, yPct, level], i) => (
        <circle key={i} cx={(xPct / 100) * 720} cy={(yPct / 100) * 202} r={1.75} fill={LEVEL_COLOR[level]} />
      ))}
    </svg>
  )
}
