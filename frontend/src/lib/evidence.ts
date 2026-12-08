import { listEvents } from "../api/events"

const EVIDENCE_CHUNK = 200

// the events route caps ids per request
export async function fetchEvidence(ids: number[]) {
  const chunks: number[][] = []
  for (let i = 0; i < ids.length; i += EVIDENCE_CHUNK) chunks.push(ids.slice(i, i + EVIDENCE_CHUNK))
  const pages = await Promise.all(chunks.map((chunk) => listEvents({ ids: chunk })))
  return pages.flat()
}
