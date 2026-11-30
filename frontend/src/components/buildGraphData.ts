import type { RelationshipOut } from "../api/indicators"

type GraphNode = { id: string; name: string }
type GraphLink = { source: string; target: string; label: string }

export function buildGraphData(
  indicatorId: number,
  indicatorLabel: string,
  relationships: RelationshipOut[]
): { nodes: GraphNode[]; links: GraphLink[] } {
  const currentId = String(indicatorId)
  const nodesById = new Map<string, GraphNode>([[currentId, { id: currentId, name: indicatorLabel }]])

  const links = relationships.map((r) => {
    const relatedId = String(r.related_indicator_id)
    if (!nodesById.has(relatedId)) {
      nodesById.set(relatedId, {
        id: relatedId,
        name: `${r.related_indicator_type}: ${r.related_indicator_value}`,
      })
    }
    const link =
      r.direction === "outbound"
        ? { source: currentId, target: relatedId }
        : { source: relatedId, target: currentId }
    return { ...link, label: r.relation_type }
  })

  return { nodes: [...nodesById.values()], links }
}
