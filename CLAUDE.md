# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project vision

This repo is building a full-stack **security platform** with two tracks:

### Track 1 — Threat Intelligence Platform (TIP)

Aggregates public threat feeds (ThreatFox, URLhaus, AbuseIPDB blacklist, MalwareBazaar, Spamhaus) into deduplicated, scored indicators with source provenance. Exposes this through an **Intelligence** tab in the frontend with two parts:

- **News sub-tab**: calls the Claude API for recent cybersecurity events/news, filtered to the platform's configured industry. Right side of the page = general recent feed; center = the subset ranked most severe *for that industry*. Not yet built.
- **Indicators sub-tab**: search by IP / URL / domain / hash across the five feeds above, surfacing context like "known honeypot" or "part of a previous compromise." Backed by `IndicatorsPage` / `IndicatorDetailPage` — in progress.

### Track 2 — SOC / SIEM platform (the newer pivot, same repo)

Simulates telemetry from a mock organization (no real credentials, ever) and runs it through a generic, DB-driven rule engine that correlates matches into incidents without per-rule Python code.

**Mock org to simulate**: a high school of ~1,200 people — 1,000+ students, 150+ faculty/staff, 50+ admins — with realistic infrastructure: domain controllers, file/storage server, SIS database server, backup server, mail server, web/portal server, LMS server, print server, DHCP/DNS, cafeteria POS server, CCTV/badge server, core/distribution/access switches, perimeter firewall, wireless controller + APs, VoIP. Scale and device/account mix should look like this org, not an enterprise.

**Three integrations, sequenced deliberately**:
1. **Active Directory** — done (simulator, connector, normalization, 20 seeded Sigma-derived rules).
2. **Windows Defender** — not started.
3. **Cisco Meraki** — not started.

Each integration's telemetry must be shaped byte-for-byte like the real vendor format, not abstracted. Target is ~100 rules total across all three once Defender/Meraki land — don't build those connectors or rules until asked, they're deliberately deferred.

**Information architecture** for the SOC side, matching standard SIEM analyst workflow — build toward this, not toward a raw-log viewer:
- **Events** — individual normalized activity records (`NormalizedEvent`), paginated, most-recent-first, "next page" fetches more from the DB.
- **Alerts** — called `Finding` in this codebase — suspicious activity flagged by a rule.
- **Incidents** — findings correlated across sources into one investigation (e.g. an AD suspicious login + a Defender suspicious process + a Meraki unusual connection, tied to one identity).
- Raw XML/JSON for a log belongs at the bottom of that log's detail view — supporting evidence, not the primary UI.

**Homepage overview** (not yet built): platform-wide status — which connectors/tools are running, last output received per tool, enable/disable toggles per tool, and a geographic map of **threat-intel feed coverage density** (how well the five IOC feeds cover a region — e.g. dark green for well-covered like the U.S., lighter toward gray for sparser coverage like the UK). This is feed coverage, not attack-origin heatmapping.

**Correctness bar when scaling rules**: realistic benign noise must stay clean *and* every rule must still fire on the cases it's meant to catch — don't let rule count growth silently create false positives or false negatives. Verify with the `test_soc_e2e.py` pattern: seed a large realistic benign stream, inject a known scenario, run the full rule batch, assert both that the known scenario fires and that nothing else does. A past full-branch review of the AD-only slice caught exactly this bug class (cross-category false matches, NULL-group conflation, a count-threshold rule re-firing) via this kind of large seeded replay, not unit tests or code review alone — reuse and scale this pattern for Defender/Meraki.

**Current blocker for the ~100-rule batch**, two parts, deliberately sequenced:

1. **Populate `attributes` — do this now.** `normalize_ad_event` (`normalization.py`) only extracts 7 fields into `NormalizedEvent` (category/action/outcome/username/hostname/src_ip/event_time); real vendor fields like `LogonType` or `AuthenticationPackageName` never get captured. The 20 current rules only really exercise 2 condition shapes at different thresholds because of this. Next step is widening `normalize_ad_event` to write the real per-event-type vendor fields into `NormalizedEvent.attributes` (a JSONB dict) — scoped per EventID, since different AD event types carry different fields (a logon event has `LogonType`/`IpAddress`; a password-change event doesn't).
2. **Teach rule matching to read `attributes` — deferred, not yet scheduled.** Even once `attributes` holds real data, `rule_engine._matches_selection` only checks top-level `NormalizedEvent` columns (`getattr(event, field, None)`) — it has no code path into the nested `attributes` dict. A rule `selection` referencing `LogonType` today would silently match nothing, with no error. This needs to change before any rule can actually key off a vendor field, but is explicitly out of scope until part 1 is done and the user revisits it.

Don't build part 2 opportunistically while doing part 1 — they're split on purpose.

The root `README.md` describes an earlier, more aspirational "Phase 0" spec (proposed `app/` package layout, `pyproject.toml`, ruff/mypy CI) that the current code has diverged from — treat the README as historical context for the TIP track's intent, not a live description of the repo layout or tooling. This file reflects actual current state.

## Commands

### Backend (Python)

```bash
source .venv/bin/activate
pip install -r requirements.txt

docker compose up -d postgres redis   # Postgres on 5432, Redis on 6379

uvicorn main:app --reload                       # main API, port 8000
uvicorn simulator.main:app --reload --port 8001  # telemetry simulator (SIMULATOR_URL)

celery -A celery_app worker --loglevel=INFO
celery -A celery_app beat --loglevel=INFO        # scheduled feed/connector polling

alembic upgrade head        # apply migrations
alembic revision --autogenerate -m "description"
```

Required env vars (`.env`, not committed): `JWT_SECRET_KEY` (app raises at import time if missing), `CLIENT_API_KEY`, `ABUSEIPDB_API_KEY`, `THREATFOX_API_KEY`. `DATABASE_URL` and `REDIS_URL` default to the local compose values if unset.

Tests hit a real Postgres database (no mocking the DB — see `conftest.py`'s `clean_db` fixture, which truncates all tables): make sure `docker compose up -d postgres` and `alembic upgrade head` have run first.

```bash
pytest                          # full suite
pytest test_rule_engine.py      # one file
pytest test_rule_engine.py -k test_count_threshold_rule_does_not_refire  # one test
```

Some `test_*.py` files are manual scratch-verification scripts with top-level `print()` rather than real pytest tests — check for `assert`/`def test_` before assuming a file is automated.

### Frontend (`frontend/`)

```bash
npm run dev       # vite dev server, http://localhost:5173
npm run build      # tsc -b && vite build
npm run lint       # oxlint
npx vitest          # tests (jsdom + testing-library)
npx vitest run frontend/src/pages/DetectPage.test.tsx   # one file
```

## Architecture

**Backend is a flat-module monolith** — `main.py`, `database.py`, `models.py`, `connectors.py`, `normalization.py`, `rule_engine.py`, `scoring.py`, `auth.py`, `config.py`, `tasks.py`, `celery_app.py` at the repo root, not a nested package. `database.py` holds all repository/query functions; `main.py` holds all FastAPI routes; there's no services/repositories layering. Follow this flat structure for new backend code rather than introducing package boundaries.

**TIP data flow**: feed connector (in `main.py`, e.g. `fetch_threatfox_iocs`/`ingest_threatfox_iocs`) → `normalization.py` → `database.py` upserts `Indicator`/`Observation` → `scoring.py` computes risk → exposed via `/indicators*` routes. Celery Beat (`celery_app.py` `beat_schedule`) polls each feed on its own interval (`tasks.py`).

**SOC data flow**: `simulator/` (a separate FastAPI app, run standalone on port 8001) generates deterministic synthetic AD telemetry (`simulator/inventory.py` builds identities/devices from a seed, `simulator/ad_events.py` generates benign events + can inject a known attack scenario) → `connectors.py` (`ADConnector`, polled by `tasks.poll_ad_connector`) fetches and calls `normalize_ad_event` (`normalization.py`) → `database.insert_normalized_event` → `rule_engine.evaluate_rules_for_event` runs every enabled `Rule` against the event → matching rules call `database.insert_finding`, and a `sequence`-kind rule additionally calls `create_or_update_incident` to group findings. Rules are DB rows (`rules_seed.py` seeds 20 of them), not Python — each has `selections` (field-match criteria) and a `condition` dict with one of 4 kinds: `match` (single event), `count_threshold` (N matching events in a window, won't re-fire on an already-covered window), `sequence` (this rule's pattern following an earlier rule's finding — the mechanism that creates incidents), `duration` (time elapsed between a start and end event pair exceeds a threshold).

**Data model** (`models.py`, SQLModel): TIP side is `Source`/`Indicator`/`Observation`/`SecurityEvent`/`Match`/`Alert`/`Relationship`; SOC side is `Identity`/`Device`/`NormalizedEvent`/`ConnectorState`/`Rule`/`Finding`/`Incident`/`IncidentFinding`/`RuleDeployment`. `AuditLog` is shared, append-only, and records alert status/assignment changes.

**RBAC**: three roles, viewer < analyst < admin, enforced per-route via `require_role(minimum_role)` in `main.py` (`ROLE_RANKS` ordering). Mutating rule/rule-deployment endpoints require `admin`; most reads require `analyst`; indicator/source/stats reads allow `viewer`.

**Frontend routes** (`frontend/src/App.tsx`): `/home`, `/intelligence`, `/detect`, `/alerts` (→ `InvestigatePage`), `/events` (→ `LogsPage`), `/indicators`, `/indicators/:id`, `/sources`, all behind `ProtectedRoute` + `Layout`. API calls live in `frontend/src/api/*.ts`, one file per resource.

## Code style

Match the existing style rather than defaulting to conventional/Black-formatted Python:
- Flat module-per-concern files, snake_case, terse but descriptive names.
- Repository functions in `database.py` open their own `with Session(engine) as session:` per call — no FastAPI dependency-injected sessions.
- No docstrings; minimal comments, and when present they read as personal notes rather than explanations.
- Errors: raise `HTTPException` directly inline at the failure site, no custom exception classes; one `except` clause per distinct failure mode with a specific status code and a short lowercase `detail` string.
- Type-hint parameters, not return types.
- Don't "fix" inconsistent import ordering or `:` spacing in existing code; use the tighter `ip: str` form in new code.
