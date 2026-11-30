import ForceGraph2D from "react-force-graph-2d"
import type { RelationshipOut } from "../api/indicators"
import { buildGraphData } from "./buildGraphData"

export function RelationshipGraph({
  indicatorId,
  indicatorLabel,
  relationships,
}: {
  indicatorId: number
  indicatorLabel: string
  relationships: RelationshipOut[]
}) {
  if (relationships.length === 0) {
    return <p>No relationships found.</p>
  }

  const graphData = buildGraphData(indicatorId, indicatorLabel, relationships)

  return <ForceGraph2D graphData={graphData} nodeLabel="name" linkLabel="label" />
}
