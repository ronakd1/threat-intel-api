import { apiFetch } from "./client"

export type UserOut = {
  id: number
  username: string
  role: string
}

export const listUsers = () => apiFetch<UserOut[]>("/users")
