const API_URL = import.meta.env.VITE_API_URL ?? "http://localhost:8000"

export async function apiFetch<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = localStorage.getItem("tip_token")
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string> | undefined),
  }
  if (token) {
    headers.Authorization = `Bearer ${token}`
  }

  const response = await fetch(`${API_URL}${path}`, { ...options, headers })

  if (!response.ok) {
    const body = await response.json().catch(() => ({ detail: response.statusText }))

    if (response.status === 401 && path !== "/login") {
      localStorage.removeItem("tip_token")
      window.location.href = "/login"
    }

    const error = new Error(body.detail ?? `Request failed with status ${response.status}`) as Error & {
      status: number
    }
    error.status = response.status
    throw error
  }

  return response.json()
}
