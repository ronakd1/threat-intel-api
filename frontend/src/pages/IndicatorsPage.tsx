import { useState } from "react"
import { Link } from "react-router-dom"
import { useQuery } from "@tanstack/react-query"
import { listIndicators } from "../api/indicators"

const PAGE_SIZE = 50

export function IndicatorsPage() {
  const [type, setType] = useState<string>("")
  const [offset, setOffset] = useState(0)

  const { data, error } = useQuery({
    queryKey: ["indicators", type, offset],
    queryFn: () => listIndicators(type || undefined, offset),
  })

  function handleTypeChange(value: string) {
    setType(value)
    setOffset(0)
  }

  return (
    <div>
      <label>
        Type
        <select value={type} onChange={(e) => handleTypeChange(e.target.value)}>
          <option value="">All</option>
          <option value="ip">IP</option>
          <option value="domain">Domain</option>
          <option value="url">URL</option>
        </select>
      </label>

      {error && <p>{error instanceof Error ? error.message : "failed to load indicators"}</p>}

      {data && data.length === 0 && <p>No indicators found.</p>}

      {data && data.length > 0 && (
        <table>
          <tbody>
            {data.map((indicator) => (
              <tr key={indicator.id}>
                <td>{indicator.canonical_value}</td>
                <td>{indicator.type}</td>
                <td>{indicator.risk_score}</td>
                <td><Link to={`/indicators/${indicator.id}`}>View</Link></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <button disabled={offset === 0} onClick={() => setOffset(offset - PAGE_SIZE)}>
        Previous
      </button>
      <button
        disabled={!data || data.length < PAGE_SIZE}
        onClick={() => setOffset(offset + PAGE_SIZE)}
      >
        Next
      </button>
    </div>
  )
}
