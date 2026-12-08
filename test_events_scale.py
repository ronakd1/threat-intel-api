from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
from sqlmodel import Session, select
from database import engine, list_normalized_events, prune_old_events, upsert_identity, insert_match, upsert_indicator
from models import Rule, Finding, SecurityEvent, NormalizedEvent
from main import app
from test_rules_api import register_and_login, set_role

client = TestClient(app)
BASE = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)

def _event(minutes: int = 0, source: str = "ad", event_type: str = "logon", hostname: str | None = "ws-001", identity_id: int | None = None, severity: str | None = None):
    time = BASE + timedelta(minutes=minutes)
    with Session(engine) as session:
        raw = SecurityEvent(source=source, external_event_id=f"{source}-{event_type}-{minutes}-{hostname}-{identity_id}", occurred_at=time, event_type=event_type, hostname=hostname, payload={})
        session.add(raw)
        session.commit()
        session.refresh(raw)
        normalized = NormalizedEvent(raw_event_id=raw.id, source=source, category="authentication", action="logon", outcome="success",
                                     hostname=hostname, identity_id=identity_id, severity=severity, attributes={}, event_time=time)
        session.add(normalized)
        session.commit()
        session.refresh(normalized)
        return normalized

def _finding(event_ids: list[int]):
    with Session(engine) as session:
        if not session.exec(select(Rule).where(Rule.rule_id == "AUTH-001")).first():
            session.add(Rule(rule_id="AUTH-001", title="x", logsource={}, selections={}, condition={}, severity="medium"))
            session.commit()
        finding = Finding(rule_id="AUTH-001", rule_version=1, severity="medium", evidence_event_ids=event_ids, explanation="x", occurred_at=BASE)
        session.add(finding)
        session.commit()
        session.refresh(finding)
        return finding

def _ids(rows):
    return [r["id"] for r in rows]

def test_events_pagination_in_sql(clean_db):
    events = [_event(minutes=i) for i in range(120)]
    page = list_normalized_events(limit=50, offset=100)
    assert _ids(page) == [e.id for e in reversed(events)][100:120]

# evidence is fetched by id: every requested event must come back, never just the default page of 50,
# or the rest would render as "no longer retained"
def test_events_route_returns_every_requested_id(clean_db):
    events = [_event(minutes=i) for i in range(150)]
    headers = register_and_login("scale_ids")
    wanted = [e.id for e in events]
    r = client.get(f"/events?ids={','.join(map(str, wanted))}", headers=headers)
    assert r.status_code == 200
    assert sorted(e["id"] for e in r.json()) == sorted(wanted)

def test_events_ids_filter_returns_exact_set(clean_db):
    events = [_event(minutes=i) for i in range(5)]
    wanted = [events[1].id, events[3].id]
    assert sorted(_ids(list_normalized_events(ids=wanted))) == sorted(wanted)

def test_events_q_matches_hostname_or_username(clean_db):
    owner = upsert_identity("user-001", "james.smith", "James Smith")
    by_host = _event(minutes=1, hostname="lt-007")
    by_user = _event(minutes=2, hostname="ws-002", identity_id=owner.id)
    _event(minutes=3, hostname="ws-003")
    assert _ids(list_normalized_events(q="lt-007")) == [by_host.id]
    assert _ids(list_normalized_events(q="james.smith")) == [by_user.id]

def test_events_source_meraki_syslog_filter(clean_db):
    api = _event(minutes=1, source="meraki", event_type="IDS Alert")
    syslog = _event(minutes=2, source="meraki", event_type="firewall")
    ad = _event(minutes=3)
    assert _ids(list_normalized_events(source="meraki_syslog")) == [syslog.id]
    assert _ids(list_normalized_events(source="meraki")) == [api.id]
    assert _ids(list_normalized_events(source="ad")) == [ad.id]

def test_events_severity_high_includes_finding_linked(clean_db):
    linked = _event(minutes=1, severity="low")
    own_high = _event(minutes=2, severity="high")
    plain = _event(minutes=3, severity="medium")
    finding = _finding([linked.id])
    high = list_normalized_events(severity="high")
    assert sorted(_ids(high)) == sorted([linked.id, own_high.id])
    assert next(r for r in high if r["id"] == linked.id)["finding_id"] == finding.id
    assert _ids(list_normalized_events(severity="medium")) == [plain.id]

def test_events_route_ids_and_cap(clean_db):
    events = [_event(minutes=i) for i in range(3)]
    headers = register_and_login("scale_analyst")
    set_role("scale_analyst", "analyst")
    r = client.get("/events", headers=headers, params={"ids": f"{events[0].id},{events[2].id}"})
    assert sorted(e["id"] for e in r.json()) == sorted([events[0].id, events[2].id])
    too_many = client.get("/events", headers=headers, params={"ids": ",".join(str(i) for i in range(1, 202))})
    assert too_many.status_code == 400
    assert too_many.json()["detail"] == "too many ids"

def test_prune_keeps_findings_and_event_detail_404s(clean_db):
    old = _event(minutes=-60 * 24 * 8)
    fresh = _event(minutes=-60)
    finding = _finding([old.id, fresh.id])
    assert prune_old_events(7, BASE) == 1
    with Session(engine) as session:
        assert session.get(NormalizedEvent, old.id) is None
        assert session.get(SecurityEvent, old.raw_event_id) is None
        assert session.get(NormalizedEvent, fresh.id) is not None
        assert session.get(Finding, finding.id).evidence_event_ids == [old.id, fresh.id]
    headers = register_and_login("scale_analyst2")
    set_role("scale_analyst2", "analyst")
    assert client.get(f"/events/{old.id}", headers=headers).status_code == 404
    assert _ids(list_normalized_events(ids=[old.id, fresh.id])) == [fresh.id]

def test_prune_keeps_security_events_referenced_by_matches(clean_db):
    old = _event(minutes=-60 * 24 * 8)
    indicator = upsert_indicator("ipv4", "198.51.100.9", BASE)
    insert_match(old.raw_event_id, indicator.id, "destination_ip", risk_snapshot=80)
    assert prune_old_events(7, BASE) == 1
    with Session(engine) as session:
        assert session.get(NormalizedEvent, old.id) is None
        assert session.get(SecurityEvent, old.raw_event_id) is not None

# beat never catches up a missed crontab, so a laptop that's off at 03:00 would never prune
def test_prune_task_runs_hourly_on_an_interval():
    from celery_app import celery_app
    entry = next(e for e in celery_app.conf.beat_schedule.values() if e["task"] == "tasks.prune_events")
    assert entry["schedule"] == 3600

# a big backlog must not become one bound parameter per row (postgres caps a statement at 65535)
def test_prune_deletes_in_sql_without_binding_ids(clean_db):
    from sqlalchemy import event as sa_event
    for i in range(30):
        _event(minutes=-60 * 24 * 8 - i)
    statements = []
    def capture(conn, cursor, statement, parameters, context, executemany):
        statements.append((statement, parameters))
    sa_event.listen(engine, "before_cursor_execute", capture)
    try:
        assert prune_old_events(7, BASE) == 30
    finally:
        sa_event.remove(engine, "before_cursor_execute", capture)
    deletes = [(s, p) for s, p in statements if s.lstrip().upper().startswith(("DELETE", "WITH"))]
    assert deletes
    assert all(len(p or {}) <= 2 for _, p in deletes)
