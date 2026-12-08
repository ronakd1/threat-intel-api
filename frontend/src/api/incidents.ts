import { apiFetch } from "./client"
import type { FindingOut } from "./findings"

export type { FindingOut }
export { listUnlinkedFindings } from "./findings"

export type IncidentOut = {
  id: number
  status: string
  risk_score: number | null
  // the most severe linked alert's severity
  severity?: string | null
  title: string
  first_seen: string
  last_seen: string
  assigned_user_id: number | null
}

export type IncidentDetailOut = {
  incident: IncidentOut
  findings: FindingOut[]
}

export type IncidentFilters = {
  status?: string
  severity?: string
}

export const listIncidents = (filters: IncidentFilters = {}) => {
  const params = new URLSearchParams(filters as Record<string, string>)
  const query = params.toString()
  return apiFetch<IncidentOut[]>(`/incidents${query ? `?${query}` : ""}`)
}

export const getIncident = (id: number) => apiFetch<IncidentDetailOut>(`/incidents/${id}`)

export const updateIncident = (id: number, body: { status?: string; assigned_user_id?: number }) =>
  apiFetch<IncidentOut>(`/incidents/${id}`, { method: "PATCH", body: JSON.stringify(body) })