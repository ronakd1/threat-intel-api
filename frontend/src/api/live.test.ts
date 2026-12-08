import { describe, it, expect, vi, beforeEach } from "vitest"
import * as client from "./client"
import { listConnectors, setConnectorEnabled } from "./connectors"
import { getConfig } from "./config"
import { listFindings, updateFinding } from "./findings"
import { listEvents } from "./events"
import { getIngestion } from "./stats"
import { getCoverage } from "./indicators"
import { LIVE_REFETCH_MS } from "../lib/live"

let spy: ReturnType<typeof vi.spyOn>

beforeEach(() => {
  vi.restoreAllMocks()
  spy = vi.spyOn(client, "apiFetch").mockResolvedValue([])
})

const calledPath = () => spy.mock.calls[0][0] as string
const calledOptions = () => spy.mock.calls[0][1] as RequestInit

describe("live api clients", () => {
  it("refetches every 15 seconds", () => {
    expect(LIVE_REFETCH_MS).toBe(15_000)
  })

  it("lists connectors", async () => {
    await listConnectors()
    expect(calledPath()).toBe("/connectors")
  })

  it("toggles a connector with PATCH", async () => {
    await setConnectorEnabled("meraki_syslog", false)
    expect(calledPath()).toBe("/connectors/meraki_syslog")
    expect(calledOptions().method).toBe("PATCH")
    expect(JSON.parse(calledOptions().body as string)).toEqual({ enabled: false })
  })

  it("requests ingestion for the chosen hours", async () => {
    await getIngestion(168)
    expect(calledPath()).toBe("/stats/ingestion?hours=168")
  })

  it("reads org config", async () => {
    await getConfig()
    expect(calledPath()).toBe("/config")
  })

  it("serializes finding statuses comma-joined", async () => {
    await listFindings({ status: ["open", "acknowledged"], unlinked: false })
    expect(calledPath()).toBe("/findings?status=open%2Cacknowledged&unlinked=false")
  })

  it("lists findings with no filters", async () => {
    await listFindings()
    expect(calledPath()).toBe("/findings")
  })

  it("patches a finding", async () => {
    await updateFinding(7, { status: "resolved" })
    expect(calledPath()).toBe("/findings/7")
    expect(calledOptions().method).toBe("PATCH")
    expect(JSON.parse(calledOptions().body as string)).toEqual({ status: "resolved" })
  })

  it("requests events by ids comma-joined", async () => {
    await listEvents({ ids: [3, 9] })
    expect(calledPath()).toBe("/events?ids=3%2C9")
  })

  it("passes source and q to events", async () => {
    await listEvents({ source: "meraki_syslog", q: "lt-007", offset: 50 })
    expect(calledPath()).toBe("/events?source=meraki_syslog&q=lt-007&offset=50")
  })

  it("requests indicator coverage", async () => {
    await getCoverage()
    expect(calledPath()).toBe("/indicators/coverage")
  })
})
