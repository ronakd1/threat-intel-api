import { apiFetch } from "./client"

export type ConfigOut = {
  org_name: string
  simulated: boolean
}

export const getConfig = () => apiFetch<ConfigOut>("/config")
