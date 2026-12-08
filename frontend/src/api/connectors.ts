import { apiFetch } from "./client"

export type Health = "healthy" | "degraded" | "disabled"

export type ConnectorOut = {
  source: string
  name: string
  enabled: boolean
  health: Health
  last_polled_at: string | null
  last_success_at: string | null
  last_event_at: string | null
  consecutive_failures: number
  lag_seconds: number | null
}

export type ConnectorsOut = {
  overall: Health
  connectors: ConnectorOut[]
}

export const listConnectors = () => apiFetch<ConnectorsOut>("/connectors")

export const setConnectorEnabled = (source: string, enabled: boolean) =>
  apiFetch<ConnectorOut>(`/connectors/${source}`, { method: "PATCH", body: JSON.stringify({ enabled }) })
