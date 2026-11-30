import { Navigate } from "react-router-dom"
import { useQuery } from "@tanstack/react-query"
import { getMe } from "../api/auth"

export function IndexRedirect() {
  const { data, isPending } = useQuery({ queryKey: ["me"], queryFn: getMe })

  if (isPending) {
    return <p>Loading...</p>
  }

  return <Navigate to={data?.role === "viewer" ? "/indicators" : "/alerts"} replace />
}
