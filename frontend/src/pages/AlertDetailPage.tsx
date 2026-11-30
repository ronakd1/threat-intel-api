import { Link, useParams } from "react-router-dom"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { getAlert, getAlertAuditLog, patchAlert } from "../api/alerts"
import { listUsers } from "../api/users"
import { getMe } from "../api/auth"

export function AlertDetailPage() {
  const { id } = useParams<{ id: string }>()
  const alertId = Number(id)
  const queryClient = useQueryClient()

  const { data: alert, error } = useQuery({
    queryKey: ["alert", alertId],
    queryFn: () => getAlert(alertId),
  })
  const { data: me } = useQuery({ queryKey: ["me"], queryFn: getMe })
  const { data: users } = useQuery({ queryKey: ["users"], queryFn: listUsers })
  const { data: auditLog } = useQuery({
    queryKey: ["alertAuditLog", alertId],
    queryFn: () => getAlertAuditLog(alertId),
  })

  const mutation = useMutation({
    mutationFn: (body: { status?: string; assigned_user_id?: number }) => patchAlert(alertId, body),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["alert", alertId] }),
  })

  if (error) {
    return <p>Not authorized to view this alert.</p>
  }

  if (!alert) {
    return null
  }

  const canEdit = me?.role === "analyst" || me?.role === "admin"
  const usernameFor = (userId: number | null) => users?.find((u) => u.id === userId)?.username ?? userId

  return (
    <div>
      <p>{alert.severity}</p>

      {canEdit ? (
        <label>
          Status
          <select
            value={alert.status}
            onChange={(e) => mutation.mutate({ status: e.target.value })}
          >
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
            <option value="false_positive">False positive</option>
          </select>
        </label>
      ) : (
        <p>{alert.status}</p>
      )}

      {canEdit ? (
        <label>
          Assign to
          <select
            value={alert.assigned_user_id ?? ""}
            onChange={(e) => mutation.mutate({ assigned_user_id: Number(e.target.value) })}
          >
            <option value="" disabled>
              Unassigned
            </option>
            {users?.map((u) => (
              <option key={u.id} value={u.id}>
                {u.username}
              </option>
            ))}
          </select>
        </label>
      ) : (
        <p>{usernameFor(alert.assigned_user_id)}</p>
      )}

      <Link to={`/indicators/${alert.indicator_id}`}>View indicator</Link>

      <ul>
        {auditLog?.map((entry) => (
          <li key={entry.id}>
            {usernameFor(entry.actor_id)} — {entry.action} — {entry.occurred_at}
          </li>
        ))}
      </ul>
    </div>
  )
}
