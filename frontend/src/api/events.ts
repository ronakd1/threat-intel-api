import { apiFetch } from "./client"

export type EventOut = {
  id: number
  source: string
  category: string
  action: string
  outcome: string
  identity_id: number | null
  device_id: number | null
  hostname: string | null
  src_ip: string | null
  dst_ip: string | null
  severity: string
  finding_id: number | null
  event_time: string
}

export type EventFilters = {
  severity?: string
  outcome?: string
  identity_id?: number
  limit?: number
  offset?: number
}

export const listEvents = (filters: EventFilters = {}) => {
  const params = new URLSearchParams(filters as Record<string, string>)
  const query = params.toString()
  return apiFetch<EventOut[]>(`/events${query ? `?${query}` : ""}`)
}
