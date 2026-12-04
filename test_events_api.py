from datetime import datetime, timezone
from fastapi.testclient import TestClient
from sqlmodel import Session
from database import engine
from models import Rule, Finding, SecurityEvent, NormalizedEvent
from main import app

client = TestClient(app)

def register_and_login(username: str, password: str = "testpass123"):
    client.post("/register", json={"username": username, "email": f"{username}@example.com", "password": password})
    token = client.post("/login", json={"username": username, "password": password}).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}

def _make_event(outcome="failure", severity="medium", event_time=None):
    event_time = event_time or datetime.now(timezone.utc)
    with Session(engine) as session:
        raw = SecurityEvent(source="ad", external_event_id=f"evt-{event_time.timestamp()}-{outcome}", occurred_at=event_time, event_type="logon", hostname="ws-001", payload={})
        session.add(raw)
        session.commit()
        session.refresh(raw)

        normalized = NormalizedEvent(raw_event_id=raw.id, source="ad", category="authentication", action="logon", outcome=outcome, severity=severity, attributes={}, event_time=event_time)
        session.add(normalized)
        session.commit()
        session.refresh(normalized)
        return normalized

def test_get_events_returns_newest_first(clean_db):
    older = _make_event(event_time=datetime(2026, 1, 1, tzinfo=timezone.utc))
    newer = _make_event(event_time=datetime(2026, 1, 2, tzinfo=timezone.utc))
    headers = register_and_login("events_analyst1")

    r = client.get("/events", headers=headers)

    assert r.status_code == 200
    ids = [e["id"] for e in r.json()]
    assert ids.index(newer.id) < ids.index(older.id)

def test_get_events_filters_to_only_finding_linked_on_high_severity(clean_db):
    with Session(engine) as session:
        session.add(Rule(rule_id="AUTH-001", title="x", logsource={}, selections={}, condition={}, severity="medium"))
        session.commit()

    linked = _make_event()
    _make_event()
    with Session(engine) as session:
        session.add(Finding(rule_id="AUTH-001", rule_version=1, severity="medium", evidence_event_ids=[linked.id], explanation="x", occurred_at=datetime.now(timezone.utc)))
        session.commit()
    headers = register_and_login("events_analyst2")

    r = client.get("/events?severity=high", headers=headers)

    assert r.status_code == 200
    assert [e["id"] for e in r.json()] == [linked.id]

def test_get_events_requires_authentication(clean_db):
    r = client.get("/events")

    assert r.status_code in (401, 403)

def test_get_events_respects_limit_and_offset(clean_db):
    for i in range(5):
        _make_event(event_time=datetime(2026, 1, 1, i, tzinfo=timezone.utc))
    headers = register_and_login("events_analyst3")

    r = client.get("/events?limit=2&offset=0", headers=headers)

    assert r.status_code == 200
    assert len(r.json()) == 2
