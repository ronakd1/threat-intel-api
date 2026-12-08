import { apiFetch } from "./client"

export type StatsOut = {
  indicators_count: number
  sources_count: number
  open_alerts_count: number | null
  open_findings_count: number | null
}

export const getStats = () => apiFetch<StatsOut>("/stats")

export type StreamCounts = {
  ad: number
  defender: number
  meraki: number
  meraki_syslog: number
}

export type IngestionBucket = {
  hour: string
  counts: StreamCounts
}

export type IngestionOut = {
  hours: number
  buckets: IngestionBucket[]
  total: number
  last_event_at: string | null
}

export const getIngestion = (hours: 24 | 168) => apiFetch<IngestionOut>(`/stats/ingestion?hours=${hours}`)
