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

def _make_raw_and_normalized(payload: dict, event_type: str, source: str = "meraki"):
    event_time = datetime(2026, 1, 3, tzinfo=timezone.utc)
    with Session(engine) as session:
        raw = SecurityEvent(source=source, external_event_id=f"detail-{event_type}", occurred_at=event_time, event_type=event_type, hostname="ws-005", payload=payload)
        session.add(raw)
        session.commit()
        session.refresh(raw)
        normalized = NormalizedEvent(raw_event_id=raw.id, source=source, category="network_connection", action="connection", outcome="denied",
                                     hostname="ws-005", src_ip="10.10.30.8", dst_ip="8.8.8.8", severity="low",
                                     attributes={"dport": 53, "dst_internal": False}, event_time=event_time)
        session.add(normalized)
        session.commit()
        session.refresh(normalized)
        return normalized

def test_get_event_detail_returns_normalized_fields_attributes_and_raw_log(clean_db):
    line = "<134>1 1767268804.223456789 mx-edge firewall src=10.10.30.8 dst=8.8.8.8 mac=AA:BB:CC:DD:EE:08 protocol=udp sport=61001 dport=53 pattern: deny all"
    event = _make_raw_and_normalized({"syslog": line}, "firewall")
    headers = register_and_login("events_detail1")

    r = client.get(f"/events/{event.id}", headers=headers)

    assert r.status_code == 200
    body = r.json()
    assert (body["id"], body["hostname"], body["outcome"], body["dst_ip"]) == (event.id, "ws-005", "denied", "8.8.8.8")
    assert body["attributes"] == {"dport": 53, "dst_internal": False}
    assert body["raw"] == {"source": "meraki", "event_type": "firewall", "payload": {"syslog": line}}

def test_get_event_detail_returns_json_payload_verbatim(clean_db):
    payload = {"eventType": "IDS Alert", "srcIp": "1.2.3.4:34195", "blocked": True}
    event = _make_raw_and_normalized(payload, "ids_alert")
    headers = register_and_login("events_detail2")

    assert client.get(f"/events/{event.id}", headers=headers).json()["raw"]["payload"] == payload

def test_get_event_detail_404s_for_unknown_event(clean_db):
    headers = register_and_login("events_detail3")
    r = client.get("/events/999999", headers=headers)
    assert r.status_code == 404
    assert r.json()["detail"] == "event not found"

def test_get_event_detail_requires_analyst(clean_db):
    from sqlmodel import select
    from models import User
    event = _make_raw_and_normalized({"syslog": "x"}, "firewall")
    headers = register_and_login("events_viewer1")
    with Session(engine) as session:
        user = session.exec(select(User).where(User.username == "events_viewer1")).first()
        user.role = "viewer"
        session.add(user)
        session.commit()
    assert client.get(f"/events/{event.id}", headers=headers).status_code == 403
