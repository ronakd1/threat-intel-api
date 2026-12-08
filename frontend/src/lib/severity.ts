export type SeverityLevel = "high" | "medium" | "low"

const BADGES: Record<SeverityLevel, { bg: string; text: string; label: string }> = {
  high: { bg: "bg-[#fceddf]", text: "text-[#ae4e2b]", label: "High" },
  medium: { bg: "bg-[#fbf3d9]", text: "text-[#997015]", label: "Medium" },
  low: { bg: "bg-[#e7f4ed]", text: "text-[#147d60]", label: "Low" },
}

export function normalizeSeverity(value: string | null | undefined): SeverityLevel {
  const v = (value ?? "").toLowerCase()
  if (v === "high" || v === "critical") return "high"
  if (v === "medium") return "medium"
  return "low"
}

export const SEVERITY_RANK: Record<SeverityLevel, number> = { low: 0, medium: 1, high: 2 }

export function severityFromRiskScore(score: number | null | undefined): SeverityLevel {
  if (score == null) return "low"
  if (score >= 80) return "high"
  if (score >= 50) return "medium"
  return "low"
}

export function severityBadge(level: SeverityLevel) {
  return BADGES[level]
}
