import { useQuery } from "@tanstack/react-query"
import { listSources } from "../api/sources"

export function SourceHealthList() {
  const { data, error, isPending } = useQuery({ queryKey: ["sources"], queryFn: listSources })

  return (
    <div>
      {error && <p className="text-red-600">{error instanceof Error ? error.message : "failed to load sources"}</p>}

      {isPending && <p>Loading...</p>}

      {data && (
        <table className="w-full border-collapse dark:text-slate-100">
          <thead>
            <tr>
              <th className="text-left border-b px-2 py-1 dark:border-slate-700">Name</th>
              <th className="text-left border-b px-2 py-1 dark:border-slate-700">Status</th>
              <th className="text-left border-b px-2 py-1 dark:border-slate-700">Reliability</th>
              <th className="text-left border-b px-2 py-1 dark:border-slate-700">Last success</th>
            </tr>
          </thead>
          <tbody>
            {data.map((source) => (
              <tr key={source.id} className="border-b dark:border-slate-800">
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
