import { apiFetch } from "./client"

export type FindingOut = {
  id: number
  rule_id: string
  rule_version: number
  severity: string
  identity_id: number | null
  device_id: number | null
  src_ip: string | null
  hostname: string | null
  evidence_event_ids: number[]
  explanation: string
  occurred_at: string
}

export type IncidentOut = {
  id: number
  status: string
  risk_score: number | null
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

export const listUnlinkedFindings = () => apiFetch<FindingOut[]>("/findings")
