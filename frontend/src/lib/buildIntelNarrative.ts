type NarrativeInput = {
  type: string
  canonical_value: string
  severity: string
  risk_score: number | null
  latest_source?: string | null
  latest_verdict?: string | null
  latest_confidence?: number | null
}

const MALWARE_TYPES = new Set(["hash", "url"])

export function buildIntelNarrative(finding: NarrativeInput): {
  category: string
  headline: string
  excerpt: string
} {
  const category = MALWARE_TYPES.has(finding.type) ? "Malware" : "Infrastructure"
  const headline = `${finding.severity} severity finding: ${finding.canonical_value}`

  const parts: string[] = []
  if (finding.latest_verdict) parts.push(finding.latest_verdict)
  if (finding.latest_confidence != null) parts.push(`confidence ${Math.round(finding.latest_confidence * 100)}%`)
  if (finding.latest_source) parts.push(`reported by ${finding.latest_source}`)

  const excerpt = parts.length > 0 ? parts.join(", ") : "No observations recorded yet."

  return { category, headline, excerpt }
}
