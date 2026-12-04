import { apiFetch } from "./client"

export type RuleDeploymentOut = {
  id: number
  rule_id: string
  source: string
  technology: string
  enabled: boolean
  deployed_at: string
}

export type RuleOut = {
  rule_id: string
  version: number
  title: string
  logsource: Record<string, unknown>
  selections: Record<string, unknown>
  condition: Record<string, unknown>
  severity: string
  enabled: boolean
  mitre_tactics: string[]
  risk_scenario: string | null
}

export type RuleDetailOut = RuleOut & {
  deployments: RuleDeploymentOut[]
}

export type RuleFilters = {
  severity?: string
  mitre_tactic?: string
  risk_scenario?: string
  source?: string
}

export type RuleCreateInput = {
  rule_id: string
  title: string
  logsource: Record<string, unknown>
  selections: Record<string, unknown>
  condition: Record<string, unknown>
  severity: string
  mitre_tactics: string[]
  risk_scenario: string | null
}

export const listRules = (filters: RuleFilters = {}) => {
  const params = new URLSearchParams(filters as Record<string, string>)
  const query = params.toString()
  return apiFetch<RuleOut[]>(`/rules${query ? `?${query}` : ""}`)
}

export const getRule = (ruleId: string) => apiFetch<RuleDetailOut>(`/rules/${ruleId}`)

export const createRule = (body: RuleCreateInput) =>
  apiFetch<RuleOut>("/rules", { method: "POST", body: JSON.stringify(body) })

export const updateRule = (ruleId: string, body: Partial<RuleCreateInput> & { enabled?: boolean }) =>
  apiFetch<RuleOut>(`/rules/${ruleId}`, { method: "PATCH", body: JSON.stringify(body) })

export const toggleRuleDeployment = (ruleId: string, deploymentId: number, enabled: boolean) =>
  apiFetch<RuleDeploymentOut>(`/rules/${ruleId}/deployments/${deploymentId}`, {
    method: "PATCH",
    body: JSON.stringify({ enabled }),
  })

export const listMitreTactics = () => apiFetch<string[]>("/mitre-tactics")

export const listRiskScenarios = () => apiFetch<string[]>("/risk-scenarios")
