import { apiFetch } from "./client"

export type SourceOut = {
  id: number
  name: string
  enabled: boolean
  reliability_weight: number
  last_success_at: string | null
}

export const listSources = () => apiFetch<SourceOut[]>("/sources")
