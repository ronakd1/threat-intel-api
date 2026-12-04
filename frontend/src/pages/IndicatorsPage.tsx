import { useState } from "react"
import { Link } from "react-router-dom"
import { useQuery } from "@tanstack/react-query"
import { listIndicators } from "../api/indicators"

const PAGE_SIZE = 50

export function IndicatorsPage() {
  const [type, setType] = useState<string>("")
  const [offset, setOffset] = useState(0)

  const { data, error, isPending } = useQuery({
    queryKey: ["indicators", type, offset],
    queryFn: () => listIndicators(type || undefined, offset),
  })

  function handleTypeChange(value: string) {
    setType(value)
    setOffset(0)
  }

  return (
    <div className="p-6 dark:text-slate-100">
      <h1 className="text-xl font-semibold mb-4">Indicators</h1>

      <label className="block mb-4">
        Type{" "}
        <select className="border rounded px-2 py-1 dark:bg-slate-900 dark:border-slate-700" value={type} onChange={(e) => handleTypeChange(e.target.value)}>
          <option value="">All</option>
          <option value="ipv4">IPv4</option>
          <option value="ipv6">IPv6</option>
          <option value="domain">Domain</option>
          <option value="url">URL</option>
        </select>
      </label>

      {isPending && <p>Loading...</p>}

      {error && <p className="text-red-600">{error instanceof Error ? error.message : "failed to load indicators"}</p>}

      {data && data.length === 0 && <p>No indicators found.</p>}

      {data && data.length > 0 && (
        <table className="w-full border-collapse">
          <thead>
            <tr>
              <th className="text-left border-b px-2 py-1 dark:border-slate-700">Value</th>
              <th className="text-left border-b px-2 py-1 dark:border-slate-700">Type</th>
              <th className="text-left border-b px-2 py-1 dark:border-slate-700">Risk score</th>
              <th className="border-b px-2 py-1 dark:border-slate-700"></th>
            </tr>
          </thead>
          <tbody>
            {data.map((indicator) => (
              <tr key={indicator.id} className="border-b dark:border-slate-800">
                <td className="px-2 py-1">{indicator.canonical_value}</td>
                <td className="px-2 py-1">{indicator.type}</td>
                <td className="px-2 py-1">{indicator.risk_score}</td>
                <td className="px-2 py-1"><Link to={`/indicators/${indicator.id}`}>View</Link></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <div className="mt-4 flex gap-2">
        <button
          className="border rounded px-2 py-1 disabled:opacity-50 dark:border-slate-700"
          disabled={offset === 0}
          onClick={() => setOffset(offset - PAGE_SIZE)}
        >
          Previous
        </button>
        <button
          className="border rounded px-2 py-1 disabled:opacity-50 dark:border-slate-700"
          disabled={!data || data.length < PAGE_SIZE}
          onClick={() => setOffset(offset + PAGE_SIZE)}
        >
          Next
        </button>
      </div>
    </div>
  )
}
