import { apiFetch } from "./client"

export type IndicatorOut = {
  id: number
  type: string
  canonical_value: string
  risk_score: number | null
  severity: string
  first_seen: string
  last_seen: string
}

export type IndicatorFindingOut = IndicatorOut & {
  latest_source: string | null
  latest_verdict: string | null
  latest_confidence: number | null
}

export type ObservationOut = {
  source: string
  verdict: string
  confidence: number | null
  observed_at: string | null
}

export type IndicatorDetailOut = IndicatorOut & {
  observations: ObservationOut[]
}

export type RelationshipOut = {
  direction: string
  relation_type: string
  related_indicator_id: number
  related_indicator_type: string
  related_indicator_value: string
}

export const listIndicators = (type?: string, offset = 0, q?: string) => {
  const params = new URLSearchParams({ offset: String(offset) })
  if (type) params.set("type", type)
  if (q) params.set("q", q)
  return apiFetch<IndicatorOut[]>(`/indicators?${params.toString()}`)
}

export const getIndicator = (id: number) => apiFetch<IndicatorDetailOut>(`/indicators/${id}`)

export const getIndicatorRelationships = (id: number) =>
  apiFetch<RelationshipOut[]>(`/indicators/${id}/relationships`)

export const getIndicatorFindings = (sort: "risk" | "new", sinceHours: number, limit = 10) => {
  const params = new URLSearchParams({
    sort,
    since_hours: String(sinceHours),
    limit: String(limit),
  })
  return apiFetch<IndicatorFindingOut[]>(`/indicators/findings?${params.toString()}`)
}

export type CoverageOut = {
  countries: Record<string, number>
  ip_indicators: number
  geolocated: number
}

export const getCoverage = () => apiFetch<CoverageOut>("/indicators/coverage")
