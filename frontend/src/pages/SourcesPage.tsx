import { useQuery } from "@tanstack/react-query"
import { listSources } from "../api/sources"

export function SourcesPage() {
  const { data, error } = useQuery({ queryKey: ["sources"], queryFn: listSources })

  if (error) {
    return <p>{error instanceof Error ? error.message : "failed to load sources"}</p>
  }

  return (
    <table>
      <tbody>
        {data?.map((source) => (
          <tr key={source.id}>
            <td>{source.name}</td>
            <td>{source.enabled ? "enabled" : "disabled"}</td>
            <td>{source.reliability_weight}</td>
            <td>{source.last_success_at ?? "never"}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}
