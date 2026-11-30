import { useQuery } from "@tanstack/react-query"
import { listSources } from "../api/sources"

export function SourcesPage() {
  const { data, error, isPending } = useQuery({ queryKey: ["sources"], queryFn: listSources })

  return (
    <div className="p-6">
      <h1 className="text-xl font-semibold mb-4">Sources</h1>

      {error && <p className="text-red-600">{error instanceof Error ? error.message : "failed to load sources"}</p>}

      {isPending && <p>Loading...</p>}

      {data && (
        <table className="w-full border-collapse">
          <thead>
            <tr>
              <th className="text-left border-b px-2 py-1">Name</th>
              <th className="text-left border-b px-2 py-1">Status</th>
              <th className="text-left border-b px-2 py-1">Reliability</th>
              <th className="text-left border-b px-2 py-1">Last success</th>
            </tr>
          </thead>
          <tbody>
            {data.map((source) => (
              <tr key={source.id} className="border-b">
                <td className="px-2 py-1">{source.name}</td>
                <td className="px-2 py-1">{source.enabled ? "enabled" : "disabled"}</td>
                <td className="px-2 py-1">{source.reliability_weight}</td>
                <td className="px-2 py-1">{source.last_success_at ?? "never"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  )
}
