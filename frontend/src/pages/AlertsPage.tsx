import { useState } from "react"
import { Link } from "react-router-dom"
import { useQuery } from "@tanstack/react-query"
import { listAlerts } from "../api/alerts"

export function AlertsPage() {
  const [status, setStatus] = useState<string>("")
  const { data, error } = useQuery({
    queryKey: ["alerts", status],
    queryFn: () => listAlerts(status || undefined),
  })

  return (
    <div>
      <select value={status} onChange={(e) => setStatus(e.target.value)}>
        <option value="">All</option>
        <option value="open">Open</option>
        <option value="investigating">Investigating</option>
        <option value="resolved">Resolved</option>
        <option value="false_positive">False positive</option>
      </select>

      {error && <p>{error instanceof Error ? error.message : "failed to load alerts"}</p>}

      {data && data.length === 0 && <p>No alerts found.</p>}

      {data && data.length > 0 && (
        <table>
          <tbody>
            {data.map((alert) => (
              <tr key={alert.id}>
                <td>{alert.severity}</td>
                <td>{alert.status}</td>
                <td>{alert.created_at}</td>
                <td><Link to={`/alerts/${alert.id}`}>View</Link></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  )
}
