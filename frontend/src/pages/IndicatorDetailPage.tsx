import { useParams } from "react-router-dom"
import { useQuery } from "@tanstack/react-query"
import { getIndicator, getIndicatorRelationships } from "../api/indicators"
import { RelationshipGraph } from "../components/RelationshipGraph"

export function IndicatorDetailPage() {
  const { id } = useParams<{ id: string }>()
  const indicatorId = Number(id)

  const { data: indicator, error, isPending } = useQuery({
    queryKey: ["indicator", indicatorId],
    queryFn: () => getIndicator(indicatorId),
  })
  const { data: relationships } = useQuery({
    queryKey: ["indicatorRelationships", indicatorId],
    queryFn: () => getIndicatorRelationships(indicatorId),
  })

  if (error) {
    return <p>{error instanceof Error ? error.message : "failed to load indicator"}</p>
  }

  if (isPending || !indicator) {
    return <p>Loading...</p>
  }

  return (
    <div className="p-6">
      <h1 className="text-xl font-semibold mb-4">{indicator.canonical_value}</h1>
      <p className="mb-2">{indicator.type}</p>
      <p className="mb-4">Risk score: {indicator.risk_score}</p>

      <h2 className="text-lg font-semibold mb-2">Observations</h2>
      <ul className="mb-4">
        {indicator.observations.map((observation, i) => (
          <li key={i}>
            <span>{observation.source}</span> — <span>{observation.verdict}</span>
          </li>
        ))}
      </ul>

      <h2 className="text-lg font-semibold mb-2">Relationships</h2>
      <RelationshipGraph
        indicatorId={indicatorId}
        indicatorLabel={`${indicator.type}: ${indicator.canonical_value}`}
        relationships={relationships ?? []}
      />
    </div>
  )
}
