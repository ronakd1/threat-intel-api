import { useQuery } from "@tanstack/react-query"
import { getStats } from "../api/stats"
import { SourceHealthList } from "../components/SourceHealthList"

export function HomePage() {
  const { data } = useQuery({ queryKey: ["stats"], queryFn: getStats })

  return (
    <div className="p-6 dark:text-slate-100">
      <h1 className="text-xl font-semibold mb-4">Home</h1>

      <div className="flex gap-4 mb-6">
        {data?.open_alerts_count != null && (
          <div className="flex-1 border rounded p-3 dark:border-slate-700 dark:bg-slate-900">
            <div className="text-xs uppercase text-gray-500 dark:text-slate-400">Open alerts</div>
            <div className="text-2xl font-semibold">{data.open_alerts_count}</div>
          </div>
        )}
        {data && (
          <div className="flex-1 border rounded p-3 dark:border-slate-700 dark:bg-slate-900">
            <div className="text-xs uppercase text-gray-500 dark:text-slate-400">Indicators tracked</div>
            <div className="text-2xl font-semibold">{data.indicators_count}</div>
          </div>
        )}
        {data && (
          <div className="flex-1 border rounded p-3 dark:border-slate-700 dark:bg-slate-900">
            <div className="text-xs uppercase text-gray-500 dark:text-slate-400">Feed sources</div>
            <div className="text-2xl font-semibold">{data.sources_count}</div>
          </div>
        )}
      </div>

      <h2 className="text-lg font-semibold mb-2">Feed health</h2>
      <SourceHealthList />
    </div>
  )
}
