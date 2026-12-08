export type CoverageLevel = 0 | 1 | 2 | 3

export const LEVEL_COLOR: Record<CoverageLevel, string> = {
  0: "#d6dfd8",
  1: "#acceb8",
  2: "#74ad8b",
  3: "#248460",
}

// relative, not absolute: quartiles of the non-zero counts, so one huge country doesn't wash the rest out
export function coverageLevels(countries: Record<string, number>) {
  const sorted = Object.values(countries).filter((n) => n > 0).sort((a, b) => a - b)
  const quantile = (q: number) => sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))]
  const [q50, q75] = [quantile(0.5), quantile(0.75)]
  const levels: Record<string, CoverageLevel> = {}
  for (const [iso2, n] of Object.entries(countries)) {
    levels[iso2] = n <= 0 ? 0 : n >= q75 ? 3 : n >= q50 ? 2 : 1
  }
  return levels
}
