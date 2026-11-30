import { useParams } from "react-router-dom"
import { useQuery } from "@tanstack/react-query"
import { getIndicator, getIndicatorRelationships } from "../api/indicators"
import { RelationshipGraph } from "../components/RelationshipGraph"

export function IndicatorDetailPage() {
  const { id } = useParams<{ id: string }>()
  const indicatorId = Number(id)

  const { data: indicator, error } = useQuery({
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

  if (!indicator) {
    return null
  }

  return (
    <div>
      <p>{indicator.canonical_value}</p>
      <p>{indicator.type}</p>
      <p>Risk score: {indicator.risk_score}</p>

      <ul>
        {indicator.observations.map((observation, i) => (
          <li key={i}>
            <span>{observation.source}</span> — <span>{observation.verdict}</span>
          </li>
        ))}
      </ul>

      <RelationshipGraph indicatorId={indicatorId} relationships={relationships ?? []} />
    </div>
  )
}
