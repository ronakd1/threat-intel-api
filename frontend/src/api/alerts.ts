import { apiFetch } from "./client"

export type AlertOut = {
  id: number
  match_id: number
  severity: string
  status: string
  assigned_user_id: number | null
  created_at: string
  updated_at: string
}

export type AlertDetailOut = AlertOut & {
  event_id: number
  indicator_id: number
}

export type AuditLogOut = {
  id: number
  actor_id: number | null
  action: string
  resource_type: string
  resource_id: number
  occurred_at: string
  details: Record<string, unknown> | null
}

export const listAlerts = (status?: string) =>
  apiFetch<AlertOut[]>(`/alerts${status ? `?status=${status}` : ""}`)

export const getAlert = (id: number) => apiFetch<AlertDetailOut>(`/alerts/${id}`)

export const patchAlert = (id: number, body: { status?: string; assigned_user_id?: number }) =>
  apiFetch<AlertOut>(`/alerts/${id}`, { method: "PATCH", body: JSON.stringify(body) })

export const getAlertAuditLog = (id: number) => apiFetch<AuditLogOut[]>(`/alerts/${id}/audit-log`)
