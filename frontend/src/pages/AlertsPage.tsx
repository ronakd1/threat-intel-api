import { useState } from "react"
import { Link } from "react-router-dom"
import { useQuery } from "@tanstack/react-query"
import { listAlerts } from "../api/alerts"

export function AlertsPage() {
  const [status, setStatus] = useState<string>("")
  const { data, error, isPending } = useQuery({
    queryKey: ["alerts", status],
    queryFn: () => listAlerts(status || undefined),
  })

  return (
    <div className="p-6">
      <h1 className="text-xl font-semibold mb-4">Alerts</h1>

      <select
        className="mb-4 border rounded px-2 py-1"
        value={status}
        onChange={(e) => setStatus(e.target.value)}
      >
        <option value="">All</option>
        <option value="open">Open</option>
        <option value="investigating">Investigating</option>
        <option value="resolved">Resolved</option>
        <option value="false_positive">False positive</option>
      </select>

      {isPending && <p>Loading...</p>}

      {error && <p className="text-red-600">{error instanceof Error ? error.message : "failed to load alerts"}</p>}

      {data && data.length === 0 && <p>No alerts found.</p>}

      {data && data.length > 0 && (
        <table className="w-full border-collapse">
          <thead>
            <tr>
              <th className="text-left border-b px-2 py-1">Severity</th>
              <th className="text-left border-b px-2 py-1">Status</th>
              <th className="text-left border-b px-2 py-1">Created</th>
              <th className="border-b px-2 py-1"></th>
            </tr>
          </thead>
          <tbody>
            {data.map((alert) => (
              <tr key={alert.id} className="border-b">
                <td className="px-2 py-1">{alert.severity}</td>
                <td className="px-2 py-1">{alert.status}</td>
                <td className="px-2 py-1">{alert.created_at}</td>
                <td className="px-2 py-1"><Link to={`/alerts/${alert.id}`}>View</Link></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  )
}
