import { useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { listRules, getRule, createRule, toggleRuleDeployment, type RuleOut } from "../api/rules"

type Tab = "rules" | "mitre" | "risk" | "tuning"

function RuleRow({ rule }: { rule: RuleOut }) {
  const [expanded, setExpanded] = useState(false)
  const [toggleError, setToggleError] = useState<string | null>(null)
  const queryClient = useQueryClient()
  const { data: detail } = useQuery({
    queryKey: ["rule", rule.rule_id],
    queryFn: () => getRule(rule.rule_id),
    enabled: expanded,
  })

  async function handleToggleDeployment(deploymentId: number, currentlyEnabled: boolean) {
    setToggleError(null)
    try {
      await toggleRuleDeployment(rule.rule_id, deploymentId, !currentlyEnabled)
    } catch (err) {
      setToggleError(err instanceof Error ? err.message : "failed to toggle deployment")
      return
    }
    queryClient.invalidateQueries({ queryKey: ["rule", rule.rule_id] })
  }

  return (
    <>
      <tr className="border-b dark:border-slate-800 cursor-pointer" onClick={() => setExpanded((v) => !v)}>
        <td className="px-2 py-1">{rule.severity}</td>
        <td className="px-2 py-1">
          <div className="font-mono text-xs text-gray-500">{rule.rule_id}</div>
          <div>{rule.title}</div>
        </td>
        <td className="px-2 py-1">
          {rule.mitre_tactics.length > 0 ? rule.mitre_tactics.join(", ") : "untagged"}
        </td>
        <td className="px-2 py-1">{rule.enabled ? "Enabled" : "Disabled"}</td>
        <td className="px-2 py-1">never</td>
      </tr>
      {expanded && detail && (
        <tr className="border-b dark:border-slate-800">
          <td colSpan={5} className="px-4 py-2 bg-gray-50 dark:bg-slate-900">
            <table className="w-full text-xs">
              <thead>
                <tr>
                  <th className="text-left">Source</th>
                  <th className="text-left">Technology</th>
                  <th className="text-left">Deployment state (display only)</th>
                  <th className="text-left"></th>
                </tr>
              </thead>
              <tbody>
                {detail.deployments.map((d) => (
                  <tr key={d.id}>
                    <td>{d.source}</td>
                    <td>{d.technology}</td>
                    <td>{d.enabled ? "enabled" : "disabled"}</td>
                    <td>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation()
                          handleToggleDeployment(d.id, d.enabled)
                        }}
                        className="border rounded px-2 py-0.5 dark:border-slate-700"
                      >
                        {d.enabled ? "Turn off" : "Turn on"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>

            {toggleError && <p className="text-red-600 mt-2">{toggleError}</p>}

            <div className="mt-3 text-xs font-semibold text-gray-500">Logic</div>
            <pre className="mt-1 p-2 bg-white dark:bg-slate-950 border dark:border-slate-700 rounded overflow-x-auto">
              {JSON.stringify({ selections: detail.selections, condition: detail.condition }, null, 2)}
            </pre>

            <div className="mt-3 text-xs font-semibold text-gray-500">Activity</div>
            <p className="text-xs text-gray-500">no findings yet</p>
          </td>
        </tr>
      )}
    </>
  )
}

function RulesTab() {
  const { data, error, isPending } = useQuery({ queryKey: ["rules"], queryFn: () => listRules() })

  if (isPending) return <p>Loading...</p>
  if (error) return <p className="text-red-600">{error instanceof Error ? error.message : "failed to load rules"}</p>
  if (data.length === 0) return <p>No rules found.</p>

  return (
    <table className="w-full border-collapse">
      <thead>
        <tr>
          <th className="text-left border-b px-2 py-1 dark:border-slate-700">Severity</th>
          <th className="text-left border-b px-2 py-1 dark:border-slate-700">Rule</th>
          <th className="text-left border-b px-2 py-1 dark:border-slate-700">Tactic</th>
          <th className="text-left border-b px-2 py-1 dark:border-slate-700">Status</th>
          <th className="text-left border-b px-2 py-1 dark:border-slate-700">Last Fired</th>
        </tr>
      </thead>
      <tbody>
        {data.map((rule) => (
          <RuleRow key={rule.rule_id} rule={rule} />
        ))}
      </tbody>
    </table>
  )
}

function AddRuleForm({ onDone }: { onDone: () => void }) {
  const queryClient = useQueryClient()
  const [ruleId, setRuleId] = useState("")
  const [title, setTitle] = useState("")
  const [severity, setSeverity] = useState("medium")
  const [selectionsText, setSelectionsText] = useState("{}")
  const [conditionText, setConditionText] = useState("{}")
  const [error, setError] = useState<string | null>(null)

  async function handleSubmit(event: React.FormEvent) {
    event.preventDefault()
    setError(null)

    let selections, condition
    try {
      selections = JSON.parse(selectionsText)
    } catch {
      setError("Selections is not valid JSON")
      return
    }
    try {
      condition = JSON.parse(conditionText)
    } catch {
      setError("Condition is not valid JSON")
      return
    }

    try {
      await createRule({
        rule_id: ruleId,
        title,
        logsource: { category: "authentication" },
        selections,
        condition,
        severity,
        mitre_tactics: [],
        risk_scenario: null,
      })
    } catch (err) {
      setError(err instanceof Error ? err.message : "failed to create rule")
      return
    }
    queryClient.invalidateQueries({ queryKey: ["rules"] })
    onDone()
  }

  return (
    <form onSubmit={handleSubmit} className="mb-4 p-4 border rounded dark:border-slate-700">
      <label htmlFor="add-rule-id" className="block text-sm mb-1">Rule ID</label>
      <input id="add-rule-id" className="block w-full border rounded px-2 py-1 mb-2 dark:bg-slate-900 dark:border-slate-700" value={ruleId} onChange={(e) => setRuleId(e.target.value)} />

      <label htmlFor="add-rule-title" className="block text-sm mb-1">Title</label>
      <input id="add-rule-title" className="block w-full border rounded px-2 py-1 mb-2 dark:bg-slate-900 dark:border-slate-700" value={title} onChange={(e) => setTitle(e.target.value)} />

      <label htmlFor="add-rule-severity" className="block text-sm mb-1">Severity</label>
      <select id="add-rule-severity" className="block w-full border rounded px-2 py-1 mb-2 dark:bg-slate-900 dark:border-slate-700" value={severity} onChange={(e) => setSeverity(e.target.value)}>
        <option value="low">low</option>
        <option value="medium">medium</option>
        <option value="high">high</option>
      </select>

      <label htmlFor="add-rule-selections" className="block text-sm mb-1">Selections (JSON)</label>
      <textarea id="add-rule-selections" className="block w-full border rounded px-2 py-1 mb-2 font-mono text-xs dark:bg-slate-900 dark:border-slate-700" value={selectionsText} onChange={(e) => setSelectionsText(e.target.value)} />

      <label htmlFor="add-rule-condition" className="block text-sm mb-1">Condition (JSON)</label>
      <textarea id="add-rule-condition" className="block w-full border rounded px-2 py-1 mb-2 font-mono text-xs dark:bg-slate-900 dark:border-slate-700" value={conditionText} onChange={(e) => setConditionText(e.target.value)} />

      {error && <p className="text-red-600 text-sm mb-2">{error}</p>}

      <button type="submit" className="border rounded px-3 py-1 dark:border-slate-700">Create</button>
    </form>
  )
}

function TagTab({ title, label, groups }: { title: string; label: string; groups: Map<string, number> }) {
  return (
    <div>
      <h2 className="text-sm font-semibold mb-2">{title}</h2>
      {groups.size === 0 && <p className="text-sm text-gray-500">No {label} tagged yet.</p>}
      <table className="w-full border-collapse">
        <tbody>
          {Array.from(groups.entries()).map(([name, count]) => (
            <tr key={name} className="border-b dark:border-slate-800">
              <td className="px-2 py-1">{name}</td>
              <td className="px-2 py-1 text-right">{count}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function MitreTab() {
  const { data } = useQuery({ queryKey: ["rules"], queryFn: () => listRules() })
  const groups = new Map<string, number>()
  for (const rule of data ?? []) {
    for (const tactic of rule.mitre_tactics) {
      groups.set(tactic, (groups.get(tactic) ?? 0) + 1)
    }
  }
  return <TagTab title="MITRE ATT&CK coverage" label="tactics" groups={groups} />
}

function RiskScenariosTab() {
  const { data } = useQuery({ queryKey: ["rules"], queryFn: () => listRules() })
  const groups = new Map<string, number>()
  for (const rule of data ?? []) {
    if (rule.risk_scenario) {
      groups.set(rule.risk_scenario, (groups.get(rule.risk_scenario) ?? 0) + 1)
    }
  }
  return <TagTab title="Risk scenarios" label="risk scenarios" groups={groups} />
}

function TuningTab() {
  return (
    <div className="p-6 flex items-center justify-center min-h-[40vh] dark:text-slate-100">
      <div className="max-w-sm text-center">
        <h2 className="text-lg font-semibold mb-2">Tuning is coming soon</h2>
        <p className="text-sm text-gray-500 dark:text-slate-400">
          Per-rule suppression and threshold overrides will land here once there's a real spec for it.
        </p>
      </div>
    </div>
  )
}

export function DetectPage() {
  const [tab, setTab] = useState<Tab>("rules")
  const [addingRule, setAddingRule] = useState(false)

  return (
    <div className="p-6 dark:text-slate-100">
      <div className="flex items-center justify-between mb-4">
        <h1 className="text-xl font-semibold">Detect</h1>
        <button onClick={() => setAddingRule((v) => !v)} className="border rounded px-3 py-1 dark:border-slate-700">
          Add Rule
        </button>
      </div>

      {addingRule && <AddRuleForm onDone={() => setAddingRule(false)} />}

      <div className="flex gap-4 border-b dark:border-slate-700 mb-4 text-sm">
        {([
          ["rules", "Rules"],
          ["mitre", "MITRE ATT&CK"],
          ["risk", "Risk Scenarios"],
          ["tuning", "Tuning"],
        ] as const).map(([key, label]) => (
          <button
            key={key}
            onClick={() => setTab(key)}
            className={`pb-2 ${tab === key ? "border-b-2 border-blue-500 font-semibold" : "text-gray-500"}`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === "rules" && <RulesTab />}
      {tab === "mitre" && <MitreTab />}
      {tab === "risk" && <RiskScenariosTab />}
      {tab === "tuning" && <TuningTab />}
    </div>
  )
}
