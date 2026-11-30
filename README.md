# Threat Intelligence Platform (TIP)

> An extensible, event-driven platform for collecting, normalizing, enriching, correlating, and operationalizing cyber threat intelligence.

**Status:** In development. This README is a proposed engineering specification, not a claim that all features are implemented.

## 1. Project vision

Build a production-minded backend that consolidates publicly available threat intelligence and matches it against security telemetry. Analysts should be able to investigate indicators, understand the evidence behind risk assessments, and receive alerts when monitored systems encounter known threats.

The project emphasizes backend engineering, data pipelines, API design, reliability, security, and testability rather than building a proprietary endpoint detection agent.

### Goals

- Aggregate multiple threat intelligence feeds through interchangeable connectors.
- Normalize and deduplicate IP addresses, domains, URLs, and file hashes.
- Preserve source provenance, confidence, timestamps, and historical observations.
- Compute explainable risk assessments and correlate related indicators.
- Ingest security events and generate actionable, deduplicated alerts.
- Provide secure REST APIs, search, and an analyst dashboard.
- Support reproducible local development and automated tests.

### Non-goals

- Replacing an enterprise SIEM, EDR, or SOAR platform.
- Writing kernel-level endpoint agents or executing malware.
- Automatically blocking production traffic or isolating devices in the initial release.
- Claiming that an indicator is malicious solely because it appears in a feed.
- Building microservices, Kubernetes infrastructure, or machine-learning models before the core workflow works.

## 2. Architecture

```mermaid
flowchart TD
    A[Public intelligence feeds] --> B[Connector workers]
    B --> C[Normalize and validate]
    C --> D[(PostgreSQL)]
    D --> E[Scoring and correlation]
    E --> D
    F[Sysmon / Wazuh / synthetic events] --> G[Event ingestion API]
    G --> D
    G --> H[Redis job queue]
    I[Scheduler] --> H
    H --> B
    H --> J[IOC matching worker]
    D --> J
    J --> K[Alert service]
    K --> D
    L[React dashboard] --> M[FastAPI REST API]
    M --> D
    M --> H
```

Start with a **modular monolith**: one Python codebase, separate API and worker processes, one relational database. Introduce a new deployable service only when an observed bottleneck or ownership boundary justifies it.

### Technology decisions

| Component | Proposed technology | Rationale |
|---|---|---|
| API | Python, FastAPI, Pydantic | Typed validation and OpenAPI documentation |
| Persistence | PostgreSQL, SQLModel/SQLAlchemy | Relational constraints, transactions, search, JSONB |
| Migrations | Alembic | Repeatable schema changes |
| HTTP client | HTTPX | Explicit timeouts, connection pooling, optional async IO |
| Background tasks | Celery + Redis | Scheduling, retries, independently scalable workers |
| Scheduler | Celery Beat | Periodic feed refreshes |
| Authentication | pwdlib Argon2, PyJWT | Extend existing password and JWT implementation |
| Frontend | React + TypeScript | Typed analyst interface, after backend MVP |
| Testing | pytest, FastAPI TestClient, HTTP mocks | Deterministic unit and integration tests |
| Infrastructure | Docker Compose, GitHub Actions | Reproducibility and CI |
| Observability | Structured logs; Prometheus metrics later | Diagnose failures and measure throughput |

Use synchronous database sessions and ordinary Celery tasks initially. Do not introduce async SQLAlchemy merely for appearance. Add concurrency deliberately where measurements justify it.

## 3. Existing foundation and next milestone

Based on the current project discussion, the existing prototype includes FastAPI, IP validation, an AbuseIPDB connector, Pydantic response models, API authentication, SQLite-backed user registration/login, and a basic test. JWT issuance and protected-route integration have been discussed; verify their implementation and tests before marking them complete. The repository itself has not been inspected.

**Next milestone:** persist normalized indicators and source observations, then integrate a second feed. Keep the current API operational during the migration from SQLite to PostgreSQL.

## 4. Proposed repository structure

```text
threat-intelligence-platform/
├── app/
│   ├── main.py
│   ├── config.py
│   ├── db.py
│   ├── api/
│   │   ├── dependencies.py
│   │   └── routes/         # auth, indicators, events, alerts, sources
│   ├── models/             # SQLModel persistence models
│   ├── schemas/            # Pydantic request and response contracts
│   ├── repositories/       # Database queries
│   ├── services/           # Business logic: scoring, matching, ingestion
│   ├── connectors/         # Provider-specific adapters
│   │   ├── base.py
│   │   ├── abuseipdb.py
│   │   ├── threatfox.py
│   │   └── urlhaus.py
│   ├── security/           # Passwords, JWT, authorization
│   └── workers/            # Celery configuration and tasks
├── migrations/
├── tests/
│   ├── unit/
│   ├── integration/
│   └── fixtures/
├── scripts/               # Synthetic event generator and seed data
├── frontend/              # Later phase
├── docs/                  # ADRs, threat model, API examples
├── .github/workflows/ci.yml
├── .env.example
├── .gitignore
├── Dockerfile
├── compose.yaml
├── pyproject.toml
└── README.md
```

Dependency direction: routes → services → repositories/connectors. Persistence models should not contain provider-specific HTTP logic. Avoid adding abstraction layers that have no concrete purpose.

## 5. Intelligence sources

| Source | Data | Implementation order |
|---|---|---|
| [AbuseIPDB](https://www.abuseipdb.com/) | IP reputation lookup | 1 — existing connector |
| [ThreatFox](https://threatfox.abuse.ch/) | Malware-associated IOCs | 2 — scheduled feed |
| [URLhaus](https://urlhaus.abuse.ch/) | Malware distribution URLs | 3 — scheduled feed |
| [AlienVault OTX](https://otx.alienvault.com/) | Community reports and indicators | 4 |
| [VirusTotal](https://www.virustotal.com/) | Hash, URL, domain and IP enrichment | 5 — optional |
| [MITRE ATT&CK](https://attack.mitre.org/) | Adversary techniques and context | Later |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Exploited vulnerability catalog | Later |

Verify current authentication, quotas, retention, redistribution and commercial-use terms before enabling each connector. CISA KEV and ATT&CK are contextual datasets, not direct malicious-IP feeds. Never fetch or execute content hosted at malicious URLs; ingest metadata only.

### Connector interface

Each adapter converts provider responses to an internal observation contract. A lookup-only adapter need not implement bulk-feed ingestion.

```python
from datetime import datetime
from typing import Literal, Protocol
from pydantic import BaseModel, Field

class ObservationIn(BaseModel):
    indicator_type: Literal['ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256']
    value: str
    source_record_id: str | None = None
    observed_at: datetime | None = None
    confidence: float | None = Field(default=None, ge=0, le=1)
    verdict: Literal['malicious', 'suspicious', 'benign', 'unknown']

class LookupConnector(Protocol):
    def lookup(self, value: str) -> list[ObservationIn]: ...

class FeedConnector(Protocol):
    def fetch_page(self, cursor: str | None) -> tuple[list[ObservationIn], str | None]: ...
```

Provider adapters handle pagination, authentication, bounded retries, rate limits and field mapping. Services handle persistence, scoring and business rules. Missing provider fields are represented as unknown, not fabricated defaults. A provider's score is not automatically equivalent to probability or confidence.

## 6. Data model

```mermaid
erDiagram
    SOURCE ||--o{ OBSERVATION : provides
    INDICATOR ||--o{ OBSERVATION : has
    SOURCE ||--o{ INGESTION_RUN : tracks
    INDICATOR ||--o{ RELATIONSHIP : from
    INDICATOR ||--o{ RELATIONSHIP : to
    SECURITY_EVENT ||--o{ MATCH : yields
    INDICATOR ||--o{ MATCH : identified_in
    MATCH ||--o| ALERT : generates
    USER ||--o{ ALERT : assigned_to
```

| Table | Key fields and constraints |
|---|---|
| users | id, username UNIQUE, email UNIQUE, password_hash, role, created_at |
| sources | id, name UNIQUE, enabled, reliability_weight, last_success_at |
| indicators | id, type, canonical_value, first_seen, last_seen, risk_score, score_version; UNIQUE(type, canonical_value) |
| observations | id, indicator_id FK, source_id FK, fingerprint, verdict, confidence, observed_at, ingested_at, expires_at, metadata JSONB; UNIQUE(source_id, fingerprint) |
| ingestion_runs | id, source_id FK, status, started_at, finished_at, cursor, counters, error_summary |
| relationships | id, from_indicator_id FK, to_indicator_id FK, relation_type, evidence_observation_id FK; unique evidence-backed edge |
| security_events | id, source, external_event_id, occurred_at, received_at, event_type, hostname, payload JSONB; UNIQUE(source, external_event_id) |
| matches | id, event_id FK, indicator_id FK, matched_field, risk_snapshot; UNIQUE(event_id, indicator_id, matched_field) |
| alerts | id, match_id UNIQUE FK, severity, status, assigned_user_id nullable FK, created_at, updated_at |
| audit_logs | id, actor_id nullable FK, action, resource_type, resource_id, occurred_at, metadata |

Use UTC timestamps. Track observation time separately from ingestion time. Persist historical evidence independently of mutable indicator scores. Add indexes for lookup keys, time-range queries, alert status and foreign keys as needed. Enforce deduplication in the database, not just Python.

### Audit logs

The `audit_logs` table is an append-only record of who changed what, and when. It answers questions such as "who marked this alert as a false positive?" or "when was this alert reassigned, and from whom?" without relying on application logs or the current state of a row.

- **Accountability.** Each entry records the acting user (`actor_id`), so analyst decisions on alerts can be traced to a person. `actor_id` is nullable for changes made by the system, such as scheduled tasks.
- **History.** Alerts and other resources only store their current state. The audit log keeps the before and after values in `metadata` (for example `{"from": "open", "to": "resolved"}`), so the full sequence of changes can be reconstructed.
- **Investigation and review.** During incident review, or when checking a disputed triage decision, entries can be filtered by `resource_type` and `resource_id` to show one alert's history, newest first.
- **Security.** Unexpected or unauthorized changes to sensitive resources leave a trace (see section 11).

Entries are never updated, deduplicated or deleted by the application. Two identical changes produce two rows. Audit logs are separate from operational logging: application logs are for debugging and may be rotated or discarded, while audit logs are durable records stored in PostgreSQL.

Currently recorded actions:

| Action | Resource | Metadata |
|---|---|---|
| `alert.status_changed` | alert | previous and new status |
| `alert.reassigned` | alert | previous and new assignee user id |

### Normalization rules

- IP: parse with `ipaddress`; canonicalize IPv6 and keep address families explicit. Exclude non-global addresses from public reputation lookups by default.
- Domain: lowercase, remove trailing dot, convert internationalized names to IDNA, validate labels.
- URL: parse, normalize scheme/host and default ports; preserve meaningful path/query semantics. Never automatically visit URLs.
- Hash: validate hexadecimal syntax and algorithm-specific length; lowercase.
- Keep original source value in restricted evidence metadata where appropriate.
- Reject malformed inputs, isolate bad feed records, and do not let one malformed item abort an entire batch.

## 7. Ingestion pipeline

1. Scheduler enqueues a feed refresh using the last committed checkpoint.
2. Worker requests a bounded page with provider-specific timeout and quota controls.
3. Adapter validates and maps records to normalized observations.
4. Transaction upserts indicator records and inserts deduplicated observations.
5. Commit the page and checkpoint together. Reprocessing a page must not create duplicate observations.
6. Recompute affected indicator scores and update ingestion metrics. Persist pending scoring work or reconcile it periodically to recover from queue-publish failures.
7. Continue pagination until the provider ends the feed or the job reaches its configured limit.

Retry transient network errors, HTTP 429 (honor Retry-After), and appropriate 5xx errors with bounded exponential backoff and jitter. Do not retry invalid credentials or malformed requests indefinitely. Prevent overlapping refreshes for the same source. Record failures and expose source freshness in the dashboard. Use at-least-once job delivery with idempotent database effects; do not promise exactly-once execution.

## 8. Risk scoring and correlation

### Initial scoring model

Implement a transparent heuristic, not an ML classifier. For each non-expired malicious or suspicious observation, derive an evidence strength from:

```text
strength = source_reliability × mapped_confidence × verdict_weight × freshness
freshness = 2 ^ (-age_days / half_life_days)
risk = round(100 × (1 - product(1 - strength_i)))
```

Use at most the strongest eligible observation per independent source group to avoid double counting syndicated reports. Example defaults (tunable, not empirically validated): malicious weight 1.0, suspicious 0.5, half-life 30 days. Define explicit provider mappings and conservative behavior for missing confidence. An unknown observation age uses ingestion time as a clearly labeled proxy. Expired observations do not contribute. Preserve contradictory benign evidence and flag disagreements for analyst review rather than silently discarding them.

If no eligible evidence exists, return an unknown assessment (null score), not a guarantee of safety. Risk is a heuristic ranking, not a calibrated probability. Store scoring version, contributing evidence IDs and a breakdown. Recompute on new evidence and periodically as evidence ages. Validate score monotonicity, expiry and source deduplication with tests.

### Initial severity policy

| Score | Severity |
|---|---|
| null | Unknown |
| 0–29 | Low |
| 30–59 | Medium |
| 60–79 | High |
| 80–100 | Critical |

Thresholds are configurable. Alert severity may additionally depend on asset context and event type. Keep asset-aware alert severity separate from global indicator risk.

### Correlation

Begin with exact matches on normalized indicator type and value. Create relationship edges only from explicit source evidence (e.g., domain resolves to IP, URL hosted on domain, malware report references hash). Store provenance and time bounds. Do not infer attacker ownership merely from shared infrastructure. PostgreSQL adjacency tables are enough for initial graph traversal; introduce Neo4j only after a demonstrated need.

## 9. API contract (proposed v1)

Prefix new endpoints with `/api/v1`. Keep existing endpoints temporarily as compatibility routes if necessary. All list endpoints use bounded pagination; timestamps are ISO 8601 UTC.

| Method | Endpoint | Purpose | Role |
|---|---|---|---|
| POST | /auth/register | Create development account | Public, configurable |
| POST | /auth/login | Issue JWT | Public |
| GET | /auth/me | Current user | Authenticated |
| GET | /indicators | Search/filter indicators | Viewer |
| GET | /indicators/{id} | Details, score and provenance | Viewer |
| POST | /indicators/lookup | Enqueue enrichment by type/value | Analyst |
| GET | /indicators/{id}/relationships | Evidence-backed graph | Viewer |
| GET | /sources | Feed status and freshness | Viewer |
| POST | /sources/{id}/sync | Enqueue manual refresh | Admin |
| POST | /events | Submit security event | Ingestion credential |
| GET | /events/{id} | Event details | Analyst |
| GET | /alerts | Search alerts | Analyst |
| PATCH | /alerts/{id} | Update status/assignee | Analyst |
| GET | /jobs/{id} | Job status | Authorized owner/admin |
| GET | /health/live | Process liveness | Public/minimal |
| GET | /health/ready | Dependency readiness | Internal |

### Example enrichment request

```http
POST /api/v1/indicators/lookup
Authorization: Bearer <access_token>
Content-Type: application/json

{"type":"ipv4","value":"203.0.113.42"}
```

```json
{"job_id":"example-job-id","status":"queued"}
```

Return HTTP 202 for accepted work, 422 for validation errors, 401 for invalid credentials, 403 for insufficient authorization, 404 for absent resources, 409 for applicable conflicts, 429 for rate limits and 503 when required internal services are unavailable. Provider failures are recorded in job status; never represent a failed lookup as benign. Use a stable error envelope and request IDs. Example IPs in this README belong to documentation ranges and are for fixtures only; do not submit them to real providers.

## 10. Event ingestion and detection

Use a lightweight adapter or script to submit Sysmon/Wazuh events from a lab VM, or replay synthetic events. No enterprise license or proprietary endpoint agent is required.

**Current status:** Sysmon for Linux (Microsoft's official port, not a Windows-only tool) is being installed directly on the development machine, with a small adapter script that reads its log output and submits matching events to `/events` using the `X-API-Key` ingestion credential. This replaces the hand-written synthetic event JSON used earlier in development with real system telemetry.

**Planned, not yet built:** Wazuh integration. Wazuh would sit between Sysmon and this API as the actual log-shipping/normalization layer the architecture diagram shows, aggregating Sysmon's output (and other host telemetry) centrally before forwarding to `/events`, rather than a one-off script reading local logs directly. Standing up Wazuh requires its own manager/indexer/dashboard stack (an official Docker Compose quickstart exists) and is a larger, separate piece of work from getting Sysmon running.

```json
{
  "source": "synthetic-lab",
  "external_event_id": "event-0001",
  "occurred_at": "2026-01-01T12:00:00Z",
  "event_type": "network_connection",
  "hostname": "lab-vm-01",
  "destination_ip": "203.0.113.42",
  "destination_port": 443,
  "process_name": "example.exe"
}
```

- Authenticate event producers with scoped, revocable credentials distinct from human JWTs.
- Validate payload size and schema, persist the event idempotently, and enqueue matching.
- Extract IPs, domains, URLs and hashes from supported event fields; compare against indexed indicators.
- Create a match and an alert when configured evidence and severity thresholds are satisfied. Repeated event submissions must not duplicate alerts.
- Return 202 after durable acceptance. Recover events that were stored but not queued through reconciliation or a transactional outbox.
- Alert states: `open`, `investigating`, `resolved`, `false_positive`; record changes in the audit log.

Demo with seeded fake intelligence, not real malicious infrastructure. The TIP detects known indicator matches, not arbitrary novel threats or all malicious behavior.

## 11. Security requirements

- Hash passwords with Argon2; never store plaintext credentials. Validate JWT signature, allowed algorithm, expiry, issuer, audience and subject. Use short-lived access tokens and enforce authorization server-side.
- Store provider credentials and signing secrets outside version control. Use distinct secrets per environment. Never log tokens or raw authorization headers.
- Disable public self-registration in deployment unless explicitly needed. New accounts cannot self-assign admin roles.
- Restrict outbound requests to known provider hosts; prevent SSRF by treating submitted URLs as data, not fetch targets.
- Enforce request limits, rate limiting, database constraints, parameterized queries and bounded queue sizes.
- Configure TLS, restricted CORS, least-privilege database accounts and private Redis/database networking.
- Minimize collected telemetry and redact sensitive fields. Configure retention, deletion and backups. Do not upload private files or internal telemetry to public enrichment providers without authorization.
- Audit sensitive changes and protect audit logs. Document the threat model and remaining limitations before public deployment.

## 12. Local development (target setup)

The following commands describe the intended repository once the configuration files are implemented. They are not verified against the current prototype.

Prerequisites: Python 3.12+, Docker with Compose, Git, and optional feed API credentials.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
cp .env.example .env
docker compose up -d postgres redis
alembic upgrade head
uvicorn app.main:app --reload
```

In separate terminals, after implementing Celery configuration:

```bash
celery -A app.workers.celery_app worker --loglevel=INFO
celery -A app.workers.celery_app beat --loglevel=INFO
```

Open `http://localhost:8000/docs` for Swagger UI. Run a fixture seed script and submit a synthetic event before enabling live providers.

### Example `.env.example`

```dotenv
APP_ENV=development
DATABASE_URL=postgresql+psycopg://tip:local_dev_password@localhost:5432/tip
REDIS_URL=redis://localhost:6379/0
JWT_SECRET=replace_with_random_secret
JWT_ISSUER=tip
JWT_AUDIENCE=tip-api
ACCESS_TOKEN_EXPIRE_MINUTES=30
ABUSEIPDB_API_KEY=
THREATFOX_API_KEY=
URLHAUS_API_KEY=
OTX_API_KEY=
VIRUSTOTAL_API_KEY=
LIVE_FEEDS_ENABLED=false
```

Environment variables are proposed configuration names; verify adapter-specific credential requirements. Example credentials are for local development only. Generate a random signing secret, for example using `python -c "import secrets; print(secrets.token_hex(32))"`. Keep `.env` ignored by Git.

## 13. Testing and operational quality

| Layer | Required coverage |
|---|---|
| Unit | Normalization, scoring, confidence mapping, expiry, JWT verification, RBAC |
| Connector | Mock successful responses, malformed JSON, timeouts, 429, authentication failures, pagination |
| Integration | PostgreSQL migrations, concurrent upserts, rollback/checkpoint behavior, event and alert deduplication |
| End-to-end | Seed feed → normalize → persist → score → ingest event → match → alert → analyst resolution |
| Failure recovery | Worker restart, duplicate job delivery, queue outage, partial feed failure |
| Security | Unauthorized access, role escalation, malformed tokens, SSRF prevention, oversized requests |

CI should run linting, type checks, unit tests and PostgreSQL-backed integration tests on each pull request. Suggested commands once configured:

```bash
ruff check .
ruff format --check .
mypy app
pytest -q
```

Track feed freshness, ingestion counts, duplicate counts, failed jobs, queue lag, enrichment latency and alert volume. Use structured logs with correlation IDs and avoid logging sensitive payloads. Document how to replay failed jobs and restore a database backup.

### Initial engineering targets (not measured results)

- Benchmark against 100,000 stored indicators and a reproducible synthetic event stream.
- Target p95 under 200 ms for indexed indicator detail queries on a documented local environment, excluding live provider calls.
- Target 100 events/second sustained for a five-minute synthetic matching test, with measured queue lag and no lost accepted events.
- Demonstrate zero duplicate observations/alerts when replaying identical fixture inputs.
- Report actual hardware, dataset, concurrency, latency distribution, error rate and bottlenecks. Adjust targets based on results rather than claiming unmeasured performance.

## 14. Implementation roadmap

| Phase | Deliverable | Acceptance criteria |
|---|---|---|
| 0 — Foundation | Existing API, user auth, tests, config | Protected endpoint rejects invalid JWTs; secrets not committed |
| 1 — Persistence | PostgreSQL, migrations, indicator and observation models | Repeated source data produces one canonical indicator and deduplicated evidence |
| 2 — Multi-source ingestion | ThreatFox and URLhaus adapters, scheduler, worker | At least two distinct intelligence providers integrated; failures visible and recoverable |
| 3 — Analysis | Explainable scoring, search, evidence and relationships | Same IOC across sources has combined provenance; stale evidence changes score |
| 4 — Detection | Event API, matching worker, alerts | Synthetic matching event creates one alert; replay creates no duplicate |
| 5 — Production readiness | RBAC, audit logs, CI, Docker, metrics, load tests | Clean checkout runs documented workflow and passes integration tests |
| 6 — Analyst experience | React dashboard, graph view, alert workflow | Analyst can trace alert to source evidence and resolve it |
| 7 — Stretch | STIX 2.1 import/export, TAXII integration, additional feeds | Validated interoperable data exchange; no breaking changes to core workflow |

**MVP exit criteria:** complete phases 0–4 with automated end-to-end tests and a reproducible local setup. Do not begin the frontend or advanced automation until the core pipeline is stable.

### First implementation sprint

- [ ] Review existing auth and AbuseIPDB implementation; move configuration out of route modules.
- [ ] Introduce PostgreSQL via Compose and create Alembic migrations.
- [ ] Implement Indicator and Observation models with unique constraints.
- [ ] Write normalization and repository upsert tests.
- [ ] Refactor AbuseIPDB to return internal observations and persist successful results.
- [ ] Implement a second connector using saved response fixtures before live requests.
- [ ] Add indicator search and detail endpoints with source evidence.
- [ ] Demonstrate two feeds contributing evidence to one indicator.

## 15. Demonstration and definition of done

A portfolio demo should show a feed refresh, a deduplicated indicator with source evidence, an explainable score, a synthetic event that generates an alert, and an analyst resolving that alert. Replay the same event to prove idempotency. Simulate a provider outage to show failure recovery. Include an architecture diagram, API documentation, test results, measured performance and known limitations in the repository.

A feature is done when its acceptance criteria are met, automated tests pass, failure modes are handled, security implications are reviewed, and documentation reflects the actual behavior. Maintain small pull requests and record major tradeoffs in architecture decision records (ADRs).

## 16. References

- [OpenCTI](https://github.com/OpenCTI-Platform/opencti) — threat knowledge graphs and intelligence integration.
- [MISP](https://github.com/MISP/MISP) — intelligence sharing and correlation.
- [STIX 2.1](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html) — structured threat intelligence.
- [TAXII 2.1](https://docs.oasis-open.org/cti/taxii/v2.1/os/taxii-v2.1-os.html) — intelligence exchange protocol.
- [MITRE ATT&CK](https://attack.mitre.org/) — adversary behavior knowledge base.

## License

Choose a project license before public distribution. Third-party feeds and datasets retain their own terms; a source-code license does not grant rights to redistribute provider data.
