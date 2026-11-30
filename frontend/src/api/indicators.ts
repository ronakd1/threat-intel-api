import { apiFetch } from "./client"

export type IndicatorOut = {
  id: number
  type: string
  canonical_value: string
  risk_score: number | null
  first_seen: string
  last_seen: string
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

export const listIndicators = (type?: string, offset = 0) => {
  const params = new URLSearchParams({ offset: String(offset) })
  if (type) params.set("type", type)
  return apiFetch<IndicatorOut[]>(`/indicators?${params.toString()}`)
}

export const getIndicator = (id: number) => apiFetch<IndicatorDetailOut>(`/indicators/${id}`)

export const getIndicatorRelationships = (id: number) =>
  apiFetch<RelationshipOut[]>(`/indicators/${id}/relationships`)
