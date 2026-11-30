import { apiFetch } from "./client"

export type Me = { id: number; username: string; role: string }

export const getMe = () => apiFetch<Me>("/auth/me")
