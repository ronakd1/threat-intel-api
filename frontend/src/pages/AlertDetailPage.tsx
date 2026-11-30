import { Link, useParams } from "react-router-dom"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { getAlert, getAlertAuditLog, patchAlert } from "../api/alerts"
import { listUsers } from "../api/users"
import { getMe } from "../api/auth"

export function AlertDetailPage() {
  const { id } = useParams<{ id: string }>()
  const alertId = Number(id)
  const queryClient = useQueryClient()

  const { data: alert, error, isPending } = useQuery({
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
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["alert", alertId] })
      queryClient.invalidateQueries({ queryKey: ["alertAuditLog", alertId] })
    },
  })

  if (error) {
    const status = error instanceof Error ? (error as Error & { status?: number }).status : undefined
    if (status === 403) {
      return <p>Not authorized to view this alert.</p>
    }
    if (status === 404) {
      return <p>Alert not found.</p>
    }
    return <p>{error instanceof Error ? error.message : "failed to load alert"}</p>
  }

  if (isPending || !alert) {
    return <p>Loading...</p>
  }

  const canEdit = me?.role === "analyst" || me?.role === "admin"
  const usernameFor = (userId: number | null) => users?.find((u) => u.id === userId)?.username ?? userId

  return (
    <div className="p-6">
      <h1 className="text-xl font-semibold mb-4">Alert #{alert.id}</h1>
      <p className="mb-2">{alert.severity}</p>

      {canEdit ? (
        <label className="block mb-2">
          Status{" "}
          <select
            className="border rounded px-2 py-1"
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
        <p className="mb-2">{alert.status}</p>
      )}

      {canEdit ? (
        <label className="block mb-2">
          Assign to{" "}
          <select
            className="border rounded px-2 py-1"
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
        <p className="mb-2">{usernameFor(alert.assigned_user_id)}</p>
      )}

      {mutation.error && (
        <p className="text-red-600 mb-2">
          {mutation.error instanceof Error ? mutation.error.message : "failed to update alert"}
        </p>
      )}

      <Link className="underline" to={`/indicators/${alert.indicator_id}`}>View indicator</Link>

      <h2 className="text-lg font-semibold mt-4 mb-2">History</h2>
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
