import { describe, it, expect, vi } from "vitest"
import { render, screen, fireEvent, waitFor } from "@testing-library/react"
import { MemoryRouter } from "react-router-dom"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { DetectPage } from "./DetectPage"
import * as rulesApi from "../api/rules"

function renderPage() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>
        <DetectPage />
      </MemoryRouter>
    </QueryClientProvider>
  )
}

const sampleRules = [
  {
    rule_id: "AUTH-001", version: 1, title: "Multiple failed logon attempts for a single account",
    logsource: { category: "authentication" }, selections: { sel_fail: { outcome: "failure" } },
    condition: { kind: "count_threshold", selection: "sel_fail", group_by: "identity_id", window_minutes: 5, min_count: 5 },
    severity: "medium", enabled: true, mitre_tactics: ["Credential Access"], risk_scenario: "Account compromise via brute force",
  },
  {
    rule_id: "AUTH-099", version: 1, title: "An untagged rule",
    logsource: { category: "authentication" }, selections: { sel_fail: { outcome: "failure" } },
    condition: { kind: "count_threshold", selection: "sel_fail", group_by: "identity_id", window_minutes: 5, min_count: 5 },
    severity: "low", enabled: true, mitre_tactics: [], risk_scenario: null,
  },
]

const sampleDetail = {
  ...sampleRules[0],
  deployments: [
    { id: 1, rule_id: "AUTH-001", source: "ad", technology: "windows_security_log", enabled: true, deployed_at: "2026-01-01T00:00:00Z" },
  ],
}

describe("DetectPage Rules tab", () => {
  it("renders all rules with their severity", async () => {
    vi.spyOn(rulesApi, "listRules").mockResolvedValue(sampleRules)
    renderPage()

    expect(await screen.findByText(/multiple failed logon attempts/i)).toBeInTheDocument()
    expect(screen.getAllByText(/medium/i).length).toBeGreaterThan(0)
  })

  it("shows Rule.enabled as the rule's status, distinct from any deployment state", async () => {
    vi.spyOn(rulesApi, "listRules").mockResolvedValue([
      sampleRules[0],
      { ...sampleRules[1], rule_id: "AUTH-100", title: "A disabled rule", enabled: false },
    ])
    renderPage()

    expect(await screen.findByText(/multiple failed logon attempts/i)).toBeInTheDocument()
    const rows = screen.getAllByRole("row")
    const enabledRow = rows.find((r) => r.textContent?.includes("Multiple failed logon attempts"))
    const disabledRow = rows.find((r) => r.textContent?.includes("A disabled rule"))
    expect(enabledRow?.textContent).toMatch(/enabled/i)
    expect(disabledRow?.textContent).toMatch(/disabled/i)
  })

  it("lets an admin toggle a deployment's state, calling toggleRuleDeployment", async () => {
    vi.spyOn(rulesApi, "listRules").mockResolvedValue(sampleRules)
    vi.spyOn(rulesApi, "getRule").mockResolvedValue(sampleDetail)
    const toggleSpy = vi.spyOn(rulesApi, "toggleRuleDeployment").mockResolvedValue({ ...sampleDetail.deployments[0], enabled: false })
    renderPage()

    const row = await screen.findByText(/multiple failed logon attempts/i)
    fireEvent.click(row)
    const toggleButton = await screen.findByRole("button", { name: /turn off/i })
    fireEvent.click(toggleButton)

    await waitFor(() => expect(toggleSpy).toHaveBeenCalledWith("AUTH-001", 1, false))
  })

  it("shows an inline error instead of throwing when toggling a deployment fails", async () => {
    vi.spyOn(rulesApi, "listRules").mockResolvedValue(sampleRules)
    vi.spyOn(rulesApi, "getRule").mockResolvedValue(sampleDetail)
    vi.spyOn(rulesApi, "toggleRuleDeployment").mockRejectedValue(new Error("insufficient role"))
    renderPage()

    const row = await screen.findByText(/multiple failed logon attempts/i)
    fireEvent.click(row)
    const toggleButton = await screen.findByRole("button", { name: /turn off/i })
    fireEvent.click(toggleButton)

    expect(await screen.findByText(/insufficient role/i)).toBeInTheDocument()
  })

  it("renders an untagged rule without crashing", async () => {
    vi.spyOn(rulesApi, "listRules").mockResolvedValue(sampleRules)
    renderPage()

    expect(await screen.findByText(/an untagged rule/i)).toBeInTheDocument()
    expect(screen.getAllByText(/untagged/i).length).toBeGreaterThan(0)
  })

  it("expands a rule row to show its deployments", async () => {
    vi.spyOn(rulesApi, "listRules").mockResolvedValue(sampleRules)
    vi.spyOn(rulesApi, "getRule").mockResolvedValue(sampleDetail)
    renderPage()

    const row = await screen.findByText(/multiple failed logon attempts/i)
    fireEvent.click(row)

    expect(await screen.findByText("windows_security_log")).toBeInTheDocument()
  })

  it("populates the detail pane's Logic tab with the rule's condition JSON", async () => {
    vi.spyOn(rulesApi, "listRules").mockResolvedValue(sampleRules)
    vi.spyOn(rulesApi, "getRule").mockResolvedValue(sampleDetail)
    renderPage()

    const row = await screen.findByText(/multiple failed logon attempts/i)
    fireEvent.click(row)

    expect(await screen.findByText(/count_threshold/)).toBeInTheDocument()
  })
})

describe("DetectPage Add Rule form", () => {
  it("calls createRule with parsed JSON when both textareas are valid", async () => {
    vi.spyOn(rulesApi, "listRules").mockResolvedValue(sampleRules)
    const createSpy = vi.spyOn(rulesApi, "createRule").mockResolvedValue(sampleRules[0])
    renderPage()

    fireEvent.click(await screen.findByText(/add rule/i))
    fireEvent.change(screen.getByLabelText(/rule id/i), { target: { value: "NEW-001" } })
    fireEvent.change(screen.getByLabelText(/title/i), { target: { value: "A new rule" } })
    fireEvent.change(screen.getByLabelText(/selections/i), { target: { value: '{"sel_fail": {"outcome": "failure"}}' } })
    fireEvent.change(screen.getByLabelText(/^condition/i), { target: { value: '{"kind": "match", "selection": "sel_fail"}' } })
    fireEvent.click(screen.getByText(/^create$/i))

    await waitFor(() => expect(createSpy).toHaveBeenCalled())
    const body = createSpy.mock.calls[0][0]
    expect(body.selections).toEqual({ sel_fail: { outcome: "failure" } })
    expect(body.condition).toEqual({ kind: "match", selection: "sel_fail" })
  })

  it("shows an inline error and does not call createRule when condition JSON is invalid", async () => {
    vi.spyOn(rulesApi, "listRules").mockResolvedValue(sampleRules)
    const createSpy = vi.spyOn(rulesApi, "createRule").mockResolvedValue(sampleRules[0])
    createSpy.mockClear()
    renderPage()

    fireEvent.click(await screen.findByText(/add rule/i))
    fireEvent.change(screen.getByLabelText(/rule id/i), { target: { value: "NEW-001" } })
    fireEvent.change(screen.getByLabelText(/title/i), { target: { value: "A new rule" } })
    fireEvent.change(screen.getByLabelText(/selections/i), { target: { value: "{}" } })
    fireEvent.change(screen.getByLabelText(/^condition/i), { target: { value: "{broken" } })
    fireEvent.click(screen.getByText(/^create$/i))

    expect(await screen.findByText(/condition is not valid json/i)).toBeInTheDocument()
    expect(createSpy).not.toHaveBeenCalled()
  })

  it("shows an inline error and does not close the form when createRule rejects", async () => {
    vi.spyOn(rulesApi, "listRules").mockResolvedValue(sampleRules)
    vi.spyOn(rulesApi, "createRule").mockRejectedValue(new Error("rule_id already exists"))
    renderPage()

    fireEvent.click(await screen.findByText(/add rule/i))
    fireEvent.change(screen.getByLabelText(/rule id/i), { target: { value: "AUTH-001" } })
    fireEvent.change(screen.getByLabelText(/title/i), { target: { value: "dup" } })
    fireEvent.change(screen.getByLabelText(/selections/i), { target: { value: "{}" } })
    fireEvent.change(screen.getByLabelText(/^condition/i), { target: { value: "{}" } })
    fireEvent.click(screen.getByText(/^create$/i))

    expect(await screen.findByText(/rule_id already exists/i)).toBeInTheDocument()
    expect(screen.getByLabelText(/rule id/i)).toBeInTheDocument()
  })
})

describe("DetectPage MITRE ATT&CK and Risk Scenarios tabs", () => {
  it("shows Credential Access with a count of rules tagged with it", async () => {
    vi.spyOn(rulesApi, "listRules").mockResolvedValue(sampleRules)
    renderPage()
    await screen.findByText(/multiple failed logon attempts/i)

    fireEvent.click(screen.getByText(/mitre att&ck/i))

    expect(await screen.findByText("Credential Access")).toBeInTheDocument()
    expect(screen.getByText("1")).toBeInTheDocument()
  })
})

describe("DetectPage Tuning tab", () => {
  it("renders a coming-soon placeholder", async () => {
    vi.spyOn(rulesApi, "listRules").mockResolvedValue(sampleRules)
    renderPage()
    await screen.findByText(/multiple failed logon attempts/i)

    fireEvent.click(screen.getByText(/^tuning$/i))

    expect(await screen.findByText(/coming soon/i)).toBeInTheDocument()
  })
})
