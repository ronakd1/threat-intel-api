import { describe, it, expect } from "vitest"
import { render } from "@testing-library/react"
import { CoverageMap } from "./CoverageMap"
import { LEVEL_COLOR, coverageLevels } from "../lib/coverageLevels"
import { COVERAGE_GRID } from "../lib/coverageGrid"

function fillsFor(container: HTMLElement, iso2: string) {
  return Array.from(container.querySelectorAll(`circle[data-country="${iso2}"]`)).map((c) => c.getAttribute("fill"))
}

describe("CoverageMap", () => {
  it("has land dots for the countries the feeds cover most", () => {
    const countries = new Set(COVERAGE_GRID.map(([, , iso2]) => iso2))
    for (const iso2 of ["US", "GB", "DE", "CN", "RU", "BR", "AU", "IN"]) expect(countries.has(iso2)).toBe(true)
  })

  it("shades a country with the most indicators darkest", () => {
    const { container } = render(<CoverageMap countries={{ US: 500, DE: 40, BR: 12, GB: 3, FR: 1 }} />)
    expect(new Set(fillsFor(container, "US"))).toEqual(new Set([LEVEL_COLOR[3]]))
    expect(new Set(fillsFor(container, "CN"))).toEqual(new Set([LEVEL_COLOR[0]]))
  })

  it("renders with empty coverage", () => {
    const { container } = render(<CoverageMap countries={{}} />)
    const fills = new Set(Array.from(container.querySelectorAll("circle")).map((c) => c.getAttribute("fill")))
    expect(fills).toEqual(new Set([LEVEL_COLOR[0]]))
  })

  it("splits non-zero counts into quartile levels", () => {
    expect(coverageLevels({ A: 1, B: 2, C: 3, D: 4, E: 0 })).toEqual({ A: 1, B: 1, C: 2, D: 3, E: 0 })
    expect(coverageLevels({ ONLY: 9 })).toEqual({ ONLY: 3 })
  })
})
