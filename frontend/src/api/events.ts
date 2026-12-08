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
  source?: string
  q?: string
  ids?: number[]
  limit?: number
  offset?: number
}

export const listEvents = (filters: EventFilters = {}) => {
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(filters)) {
    if (value === undefined || value === "") continue
    params.set(key, Array.isArray(value) ? value.join(",") : String(value))
  }
  const query = params.toString()
  return apiFetch<EventOut[]>(`/events${query ? `?${query}` : ""}`)
}

export type RawEventOut = {
  source: string
  event_type: string
  payload: Record<string, unknown>
}

export type EventDetailOut = EventOut & {
  attributes: Record<string, unknown>
  raw: RawEventOut
}

export const getEvent = (id: number) => apiFetch<EventDetailOut>(`/events/${id}`)
