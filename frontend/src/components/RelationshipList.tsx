import { Link } from "react-router-dom"
import type { RelationshipOut } from "../api/indicators"

export function RelationshipList({ relationships }: { relationships: RelationshipOut[] }) {
  if (relationships.length === 0) {
    return <p>No relationships found.</p>
  }

  return (
    <ul className="dark:text-slate-100">
      {relationships.map((r, i) => (
        <li key={i}>
          {r.relation_type} →{" "}
          <Link to={`/indicators/${r.related_indicator_id}`}>
            {r.related_indicator_type}: {r.related_indicator_value}
          </Link>
        </li>
      ))}
    </ul>
  )
}
