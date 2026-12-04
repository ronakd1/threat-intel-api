import { SourceHealthList } from "../components/SourceHealthList"

export function SourcesPage() {
  return (
    <div className="p-6 dark:text-slate-100">
      <h1 className="text-xl font-semibold mb-4">Sources</h1>
      <SourceHealthList />
    </div>
  )
}
