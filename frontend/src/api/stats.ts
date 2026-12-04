import { apiFetch } from "./client"

export type StatsOut = {
  indicators_count: number
  sources_count: number
  open_alerts_count: number | null
}

export const getStats = () => apiFetch<StatsOut>("/stats")
