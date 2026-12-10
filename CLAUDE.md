# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project vision

This repo is building a full-stack **security platform** with two tracks:

### Track 1 — Threat Intelligence Platform (TIP)

Aggregates public threat feeds (ThreatFox, URLhaus, AbuseIPDB blacklist, MalwareBazaar, Spamhaus) into deduplicated, scored indicators with source provenance. Exposes this through an **Intelligence** tab in the frontend with two parts:

- **News sub-tab**: calls the Claude API for recent cybersecurity events/news, filtered to the platform's configured industry. Right side of the page = general recent feed; center = the subset ranked most severe *for that industry*. The Claude API news feed is not built yet: `IntelligencePage` has the News tab, but it currently shows indicator-derived findings (top-risk and newly seen indicators, plus an IOC search) instead.
- **Indicators sub-tab**: search by IP / URL / domain / hash across the five feeds above, surfacing context like "known honeypot" or "part of a previous compromise." Backed by `IndicatorsPage` / `IndicatorDetailPage` — in progress.

### Track 2 — SOC / SIEM platform (the newer pivot, same repo)

Simulates telemetry from a mock organization (no real credentials, ever) and runs it through a generic, DB-driven rule engine that correlates matches into incidents without per-rule Python code.

**Mock org to simulate**: a high school of ~1,200 people — 1,000+ students, 150+ faculty/staff, 50+ admins — with realistic infrastructure: domain controllers, file/storage server, SIS database server, backup server, mail server, web/portal server, LMS server, print server, DHCP/DNS, cafeteria POS server, CCTV/badge server, core/distribution/access switches, perimeter firewall, wireless controller + APs, VoIP. Scale and device/account mix should look like this org, not an enterprise.

**Three integrations — all built** (simulator, connector, normalization, rules, celery polling, e2e replay each):
1. **Active Directory** — Windows Security Log XML: logon/logoff (4624/4625/4634), password changes (4723/4724), group adds (4728 global, 4732 local, 4756 universal), lockouts (4740, category `account_lockout`), account creation (4720, `account_management`, normalized `username` is the *creator*), Kerberos TGT/service tickets (4768/4769, `kerberos`, version-0 field set, `user@REALM` and `::ffff:` stripped), and audit-log cleared (1102, `audit`; its fields live under `UserData/LogFileCleared`, not `EventData`). 4624 also records the target machine as attribute `target_host`, and `ingest_ad_events` adds that machine's inventory `device_type` as `target_device_type` (and a 4740's caller's as `caller_device_type`) so rules key on server/DC, not on names. The raw `SecurityEvent.event_type` is the normalized action. 32 rules (`AUTH-*`, `KERB-*`, `ACCT-*`, `AUDIT-*`, `CRED-*`, `PRIV-*`, `SESSION-*`).
2. **Windows Defender (MDE)** — Advanced Hunting `ProcessCreated` (`process_execution`), `RegistryValueSet` (`registry`), `FileCreated`/`FileRenamed` (`file_activity`) and `ConnectionSuccess` (`endpoint_network`, kept apart from Meraki's `network_connection`). The registry/file/network tables have no `AccountName`; the user is `InitiatingProcessAccountName`. ActionTypes outside `DEFENDER_ACTIONS` are skipped and counted per type in the ingest result's `unsupported`. 28 rules (`DEFEND-*`).
3. **Cisco Meraki MX** — two streams: Dashboard API security events (IDS Alert / File Scanned / TLS Decrypt Alert, `MerakiConnector`, `Link`-header pagination) and syslog firewall + URL lines (`MerakiSyslogConnector`, MX18.101+ `firewall` format). 32 rules (`MERAKI-*`); `MERAKI-022` flags connections to IPs in the TIP indicator feeds (`ti_match`).

Plus 8 cross-source `sequence` rules (`XSRC-*`; `XSRC-007` was renamed `AUDIT-002` and `seed_rules` disables ids in `RETIRED_RULE_IDS`) that create incidents spanning sources. **100 rules total.** A few Meraki values are modeled, not vendor-verified: the coin-miner IDS message (`MERAKI-026` keys only on "cryptocurrency"), and Tor/LNK detection uses URL-log domains (`MERAKI-027/032`) and the File Scanned `uri` (`MERAKI-031`) because NBAR's Tor name and AMP's LNK `fileType` aren't documented.

Each integration's telemetry must be shaped byte-for-byte like the real vendor format, not abstracted — check field shapes against the vendor's official docs/samples before building on them (e.g. Meraki IDS `srcIp` is `ip:port`, `priority` is a string, File Scanned `disposition` is capitalized `Malicious`).

**Simulator inventory** (`simulator/inventory.py`): deterministic from a seed — 40 devices (25 workstations on staff/student VLANs `10.10.20.x`/`10.10.30.x`, 2 servers + DC on `10.10.10.x`, 12 Meraki network devices: `mx-edge` MX250, `ms-*` switches, `mr-ap-*` APs), identities, and DHCP leases. Internal DNS is `10.10.10.53`. Each injector in a simulator uses a distinct host so per-host rule windows never overlap in replays. Hostnames are canonicalized to lowercase short form (no domain) by `_canonical_hostname` in all normalizers so findings line up across sources. Meraki events resolve to a device by MAC first; an unknown or missing MAC (TLS alerts carry none) falls back to the DHCP lease on `client_ip`, or `src_ip` if that is empty. BYOD/guest devices never resolve to a hostname, so the Meraki syslog `count_threshold` rules group by `src_ip`; when every event in a fired window shares one hostname, the rule engine still stamps that hostname on the finding.

**Information architecture** for the SOC side, matching standard SIEM analyst workflow — build toward this, not toward a raw-log viewer:
- **Events** — individual normalized activity records (`NormalizedEvent`), paginated, most-recent-first, "next page" fetches more from the DB.
- **Alerts** — called `Finding` in this codebase — suspicious activity flagged by a rule.
- **Incidents** — findings correlated across sources into one investigation (e.g. an AD suspicious login + a Defender suspicious process + a Meraki unusual connection, tied to one identity).
- Raw XML/JSON for a log belongs at the bottom of that log's detail view — supporting evidence, not the primary UI. Built: `GET /events/{id}` returns the normalized event + `attributes` + `raw` (source, event_type, payload); `LogsPage` rows expand to show it (syslog verbatim, JSON pretty-printed).

**Three-source incident**: AUTH-001 → AUTH-002 (AD brute force then success) → `XSRC-004` (Defender encoded PowerShell, same identity) → `XSRC-005` (Meraki TLS alert to a duckdns host, same identity) lands in one incident. Step 3 deliberately isn't a MALWARE-CNC or unblocked IDS alert, which would also fire `XSRC-002`/`XSRC-001` and split the chain.

**Benign noise vs. single-event rules**: everyday lockouts, IT account creation (identities `IT_ADMIN_IDS`), lockouts mostly called from the portal server (AUTH-017 counts only workstation callers, via `caller_device_type`), AES Kerberos tickets and single file renames are in the benign streams (`generate_benign_ad_extras`, `generate_benign_defender_extras`, and the live generator). Rules on those events alert only as bursts (AUTH-017, ACCT-001, KERB-002, DEFEND-019), sequences, or from the student VLAN (`startswith 10.10.30.`, AUTH-019/020). The rule engine has no negation, so "unusual" is expressed that way.

**Homepage overview** (built; every number is live and refetches every 15 s, `LIVE_REFETCH_MS` in `frontend/src/lib/live.ts`). It shows:
- **Connector rows** from `GET /connectors`: one per stream (`ad`, `defender`, `meraki`, `meraki_syslog`), with health and last output. Admins get a working enable/disable switch (`PATCH /connectors/{source}`, audited as `connector.toggled`); a disabled connector's poll task returns `{"skipped": "disabled"}`. Each poll, and the sysmon adapter, holds a Redis single-flight lock (`tasks.single_flight`, 15 min TTL, keyed by DB name), so a run beat fires while the previous one is still going returns `{"skipped": "already running"}`.
- **Health per connector**: healthy = no consecutive failures and a successful poll within 3 minutes; degraded otherwise; disabled when switched off. Lag is read from the `minute:index` cursor.
- **Ingestion bars** from `GET /stats/ingestion?hours=24|168`.
- **"Alerts to triage"** = findings in `open` or `acknowledged`.
- **Coverage map**: `CoverageMap` shades a Natural Earth land grid (`frontend/src/lib/coverageGrid.ts`, generated once by `frontend/scripts/build-coverage-grid.mjs`) by the quartile of each country's IP-indicator count from `GET /indicators/coverage`. Countries come from `Indicator.country`, set at upsert by `geoip.py` from the DB-IP Country Lite CSV.
  - Setup: run `python fetch_geoip_data.py`. It writes the gitignored `data/dbip-country-lite.csv` and backfills countries for indicators already in the DB. Running workers pick the file up without a restart, and an indicator still missing a country gets one the next time a feed reports it.
  - The data is CC BY 4.0: keep the `IP geolocation by DB-IP` attribution in the UI.
  - Without the CSV, countries stay `None` and the map renders unshaded.
  - This is feed coverage, not attack-origin heatmapping.

**Alert triage**: findings carry `status`, one of `open`, `acknowledged`, `resolved` or `false_positive`, plus `assigned_user_id`. Analysts triage them on `/findings` (`AlertsPage`) via `PATCH /findings/{id}`; any closed or acknowledged alert can be reopened. Each row expands to the alert's details: why it fired, user (`FindingOut.username`), host, its incident (`FindingOut.incident_id`, the earliest if several), and its evidence events, each expanding to fields + raw log via the shared `EvidenceTable`/`EventDetail` components that the incident view also uses. Changes are audited as `finding.status_changed` and `finding.reassigned`. An incident's `severity` in the API is its worst linked finding's severity (`Incident.risk_score` is never written). Resolving an incident resolves its linked findings that are still open or acknowledged; a `false_positive` keeps its verdict. `GET /findings` defaults to `unlinked=true` (the incident queue's loose alerts).

**Retention**: `tasks.prune_events` runs hourly (an interval, since beat never catches up a missed crontab) and deletes, in one SQL statement, normalized events older than `EVENT_RETENTION_DAYS` (default 7), plus their raw `security_events` unless a TIP `Match` references one. Findings, incidents and audit logs are never deleted. The incident view shows a pruned evidence id as "Event no longer retained".

**Org identity**: `GET /config` serves `ORG_NAME` (default `Northwood High`) and `SIMULATED_ENVIRONMENT` (default `true`). The sidebar shows the org and the "SIMULATED DATA" footer only when simulated.

**Correctness bar when scaling rules**: realistic benign noise must stay clean *and* every rule must still fire on the cases it's meant to catch — don't let rule count growth silently create false positives or false negatives. Verify with the `test_soc_e2e.py` pattern: seed a large realistic benign stream, inject a known scenario, run the full rule batch, assert both that the known scenario fires and that nothing else does. A past full-branch review of the AD-only slice caught exactly this bug class (cross-category false matches, NULL-group conflation, a count-threshold rule re-firing) via this kind of large seeded replay, not unit tests or code review alone — The pattern is in place for every source: `test_soc_e2e.py` has AD, Defender, Meraki security-event, Meraki syslog, AD→Meraki, Defender→Meraki, three-source, new-AD-telemetry, new-Defender-telemetry, Defender cross-source and new-Meraki replays, each asserting the exact set of rule IDs that fire. Any new rule needs a scenario in the matching replay, and `count_threshold` rules also need a one-below-threshold test and a no-re-fire test.

**Vendor fields are available to rules.** Every normalizer writes its per-event-type vendor fields into `NormalizedEvent.attributes` (JSONB), and `rule_engine` selections read a real column first, then fall back to `attributes`. Selection values can be a plain value (equality), a list (in), or a dict of case-insensitive text operators that must all hold: `contains`, `startswith`, `contains_any`, `contains_all`. A rule only sees events whose `category` equals its `logsource.category`. A `None` group-by value means the rule doesn't fire.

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

Required env vars (`.env`, not committed): `JWT_SECRET_KEY` (app raises at import time if missing), `CLIENT_API_KEY`, `ABUSEIPDB_API_KEY`, `THREATFOX_API_KEY`. `DATABASE_URL` and `REDIS_URL` default to the local compose values if unset; `URLHAUS_API_KEY` defaults to `THREATFOX_API_KEY`, and `SIMULATOR_URL`/`MERAKI_ORG_ID`/the `*_REFRESH_MINUTES` intervals all have defaults in `config.py`.

Other optional env vars, all with defaults:
- `ORG_NAME`
- `SIMULATED_ENVIRONMENT`
- `EVENT_RETENTION_DAYS` (7)
- `GEOIP_CSV_PATH` (`data/dbip-country-lite.csv`)
- `TEST_DATABASE_URL`
- For the simulator: `SIMULATOR_MODE` (`live`, or `replay`) and `SIMULATOR_TZ` (`America/New_York`)

Tests hit a real Postgres database (no mocking the DB — see `conftest.py`'s `clean_db` fixture, which truncates all tables, users included).
- **They run against a separate `tip_test` database, never the dev `tip` one.** `conftest.py` points `DATABASE_URL` at `TEST_DATABASE_URL` (default `.../tip_test`) before anything imports `database`, and `clean_db` refuses to truncate a database whose name doesn't end in `_test`.
- One-time setup:
  - `docker compose exec -T postgres createdb -U tip tip_test`
  - `DATABASE_URL=postgresql+psycopg://tip:local_dev_password@localhost:5432/tip_test alembic upgrade head`
- Every new migration must be applied to both databases.
- Don't run two DB-backed pytest processes at once: they truncate each other's data.
- From a git worktree, pass `-p threat-intel-api` to `docker compose` so it reuses the main checkout's containers.

```bash
pytest                          # full suite (~610 tests, 25–40 min, mostly the e2e replays and the 24h live day)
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
npx vitest run src/pages/DetectPage.test.tsx   # one file (run from frontend/)
```

## Architecture

**Backend is a flat-module monolith** — `main.py`, `database.py`, `models.py`, `connectors.py`, `normalization.py`, `rule_engine.py`, `scoring.py`, `auth.py`, `config.py`, `tasks.py`, `celery_app.py`, `sysmon_adapter.py` at the repo root, not a nested package. `database.py` holds all repository/query functions; `main.py` holds all FastAPI routes; there's no services/repositories layering. Follow this flat structure for new backend code rather than introducing package boundaries.

**TIP data flow**: feed connector (in `main.py`, e.g. `fetch_threatfox_iocs`/`ingest_threatfox_iocs`) → `normalization.py` → `database.py` upserts `Indicator`/`Observation` → `scoring.py` computes risk → exposed via `/indicators*` routes. Celery Beat (`celery_app.py` `beat_schedule`) polls each feed on its own interval (`tasks.py`). Beat also runs `tasks.run_sysmon_adapter`, which reads the local Linux Sysmon journal via `journalctl` (cursor in `.sysmon_cursor`) and POSTs network-connection events to the main API's `/events`. It is separate from the simulated SOC pipeline.

**Simulator modes**: `SIMULATOR_MODE=live` is the default.
- **Live mode** (`simulator/live.py`) generates each minute's events up to the wall clock, deterministic per `(seed, source, minute)`.
  - Rates: Poisson counts on a school-day profile in `SIMULATOR_TZ`, from `PEAK_RATES` of 1 / 1.5 / 0.5 / 20 events per minute for AD / Defender / Meraki / syslog. These rates are bounded by benign-noise rule thresholds: raise them only after re-running the live 24h replay.
  - Cursors: `"minute:index"`. The first poll backfills 24 h, a cursor older than 24 h is clamped, and connectors fetch `PAGE_SIZE` 500 per poll.
  - Scenarios: one of the 46 `SCENARIOS` (each listing the exact rule IDs it fires) is scheduled per hour with probability 0.6, rotating across workstations. Benign traffic avoids the scenario's host and identity in a quiet window around it. `syslog_known_bad_ip` needs a TIP indicator, so it is skipped until a feed has run.
- **Replay mode** (`SIMULATOR_MODE=replay`) serves the old fixed 2026 batches that the replay tests use.
- Live correctness is pinned by `test_soc_e2e.py::test_live_scenario_fires_exactly_its_rules` (per scenario) and `test_live_stream_24h_fires_only_scheduled_scenarios` (about 15k events, about 10 min).

**SOC data flow**: `simulator/` (a separate FastAPI app, run standalone on port 8001) generates deterministic synthetic telemetry (`simulator/inventory.py` builds identities/devices/DHCP leases from a seed; `ad_events.py`, `defender_events.py`, `meraki_events.py`, `meraki_syslog.py` each generate a benign stream + `inject_*_scenario` functions; newer scenarios are plain `scenario_*(start, identity, host, ...)` builders shared by the replays and live mode) → `connectors.py` (`ADConnector`, `DefenderConnector`, `MerakiConnector`, `MerakiSyslogConnector`, each polled by a `tasks.poll_*` celery-beat task with its cursor in `ConnectorState`) fetches and calls the matching `normalize_*` in `normalization.py` → `database.insert_normalized_event` → `rule_engine.evaluate_rules_for_event` runs every enabled `Rule` against the event → matching rules call `database.insert_finding`, and a `sequence`-kind rule additionally calls `create_or_update_incident` to group findings. Rules are DB rows (`rules_seed.py` seeds 100 of them via `seed_rules`, each with a `RuleDeployment` per source), not Python — each has `selections` (field-match criteria) and a `condition` dict with one of 4 kinds: `match` (single event), `count_threshold` (N matching events in a window, won't re-fire on an already-covered window), `sequence` (this rule's pattern following an earlier rule's finding — the mechanism that creates incidents; because connectors drain backlogs independently, when the earlier finding lands `rule_engine._fire_sequences_after` also looks forward over the window for matching events already stored, and neither path fires twice for one event), `duration` (time elapsed between a start and end event pair exceeds a threshold).

**Data model** (`models.py`, SQLModel): TIP side is `Source`/`Indicator`/`Observation`/`SecurityEvent`/`Match`/`Alert`/`Relationship`; SOC side is `Identity`/`Device`/`DHCPLease`/`NormalizedEvent`/`ConnectorState`/`Rule`/`Finding`/`Incident`/`IncidentFinding`/`RuleDeployment`. `User` holds login accounts and roles; `/register` defaults new users to `analyst`. `AuditLog` is shared and append-only. It records status and assignment changes on alerts, incidents and findings, plus connector toggles.

**RBAC**: three roles, viewer < analyst < admin, enforced per-route via `require_role(minimum_role)` in `main.py` (`ROLE_RANKS` ordering).
- `admin`: mutating rule/rule-deployment endpoints and `PATCH /connectors/*`.
- `analyst`: most reads (`/connectors`, `/stats/ingestion` and `/findings` among them) and finding triage.
- `viewer`: indicator/source/stats reads, `/indicators/coverage` and `/config`.

**Frontend routes** (`frontend/src/App.tsx`): `/home`, `/intelligence`, `/detect`, `/alerts` (→ `InvestigatePage`, the incident workspace; `?incident=<id>` opens one), `/findings` (→ `AlertsPage`, alert triage), `/events` (→ `LogsPage`; `?q=` filters by hostname or username), `/indicators` (`?q=` searches), `/indicators/:id`, `/sources`. All are behind `ProtectedRoute` + `Layout`; `/login` is the only public route. The topbar search sends IPs, URLs, hashes and dotted domains to `/indicators?q=` and bare host or user names to `/events?q=`. The topbar bell counts unresolved incidents first seen since its last click. API calls live in `frontend/src/api/*.ts`, one file per resource.

## Code style

Match the existing style rather than defaulting to conventional/Black-formatted Python:
- Flat module-per-concern files, snake_case, terse but descriptive names.
- Repository functions in `database.py` open their own `with Session(engine) as session:` per call — no FastAPI dependency-injected sessions.
- No docstrings; minimal comments, and when present they read as personal notes rather than explanations.
- Errors: raise `HTTPException` directly inline at the failure site, no custom exception classes; one `except` clause per distinct failure mode with a specific status code and a short lowercase `detail` string.
- Type-hint parameters, not return types.
- Don't "fix" inconsistent import ordering or `:` spacing in existing code; use the tighter `ip: str` form in new code.
