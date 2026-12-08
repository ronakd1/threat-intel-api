import { apiFetch } from "./client"

export type FindingStatus = "open" | "acknowledged" | "resolved" | "false_positive"

export const FINDING_STATUSES: FindingStatus[] = ["open", "acknowledged", "resolved", "false_positive"]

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
  status: FindingStatus
  assigned_user_id: number | null
  rule_title: string | null
  incident_id?: number | null
  username?: string | null
}

export type FindingFilters = {
  status?: FindingStatus[]
  unlinked?: boolean
  limit?: number
  offset?: number
}

export const listFindings = (filters: FindingFilters = {}) => {
  const params = new URLSearchParams()
  if (filters.status?.length) params.set("status", filters.status.join(","))
  if (filters.unlinked !== undefined) params.set("unlinked", String(filters.unlinked))
  if (filters.limit !== undefined) params.set("limit", String(filters.limit))
  if (filters.offset !== undefined) params.set("offset", String(filters.offset))
  const query = params.toString()
  return apiFetch<FindingOut[]>(`/findings${query ? `?${query}` : ""}`)
}

export const listUnlinkedFindings = () => listFindings()

export const updateFinding = (id: number, body: { status?: FindingStatus; assigned_user_id?: number | null }) =>
  apiFetch<FindingOut>(`/findings/${id}`, { method: "PATCH", body: JSON.stringify(body) })
