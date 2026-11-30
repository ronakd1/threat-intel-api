import ForceGraph2D from "react-force-graph-2d"
import type { RelationshipOut } from "../api/indicators"

export function RelationshipGraph({
  indicatorId,
  relationships,
}: {
  indicatorId: number
  relationships: RelationshipOut[]
}) {
  if (relationships.length === 0) {
    return <p>No relationships found.</p>
  }

  const nodeIds = new Set<string>([String(indicatorId)])
  const nodes = [{ id: String(indicatorId) }]
  const links = relationships.map((r) => {
    const relatedId = String(r.related_indicator_id)
    if (!nodeIds.has(relatedId)) {
      nodeIds.add(relatedId)
      nodes.push({ id: relatedId })
    }
    return r.direction === "outbound"
      ? { source: String(indicatorId), target: relatedId }
      : { source: relatedId, target: String(indicatorId) }
  })

  return <ForceGraph2D graphData={{ nodes, links }} />
}
