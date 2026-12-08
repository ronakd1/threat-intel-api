from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
from database import ingestion_buckets, insert_security_event, insert_normalized_event
from main import app
from test_rules_api import register_and_login, set_role

client = TestClient(app)
NOW = datetime(2026, 12, 8, 15, 20, tzinfo=timezone.utc)

def _event(source: str, event_type: str, time, n: int = 0):
    raw = insert_security_event(source, f"{source}-{event_type}-{time.isoformat()}-{n}", time, event_type, None, {})
    insert_normalized_event(raw_event_id=raw.id, source=source, category="network_connection", action="connection", outcome="allowed", event_time=time)

def test_ingestion_buckets_zero_filled_24(clean_db):
    _event("ad", "4624", NOW - timedelta(hours=3))
    result = ingestion_buckets(24, NOW)
    assert result["hours"] == 24 and len(result["buckets"]) == 24
    assert result["buckets"][0]["hour"] == datetime(2026, 12, 7, 16, 0, tzinfo=timezone.utc)
    assert result["buckets"][-1]["hour"] == datetime(2026, 12, 8, 15, 0, tzinfo=timezone.utc)
    hit = next(b for b in result["buckets"] if b["hour"] == datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc))
    assert hit["counts"] == {"ad": 1, "defender": 0, "meraki": 0, "meraki_syslog": 0}
    assert result["total"] == 1
    assert result["last_event_at"] == NOW - timedelta(hours=3)

def test_ingestion_splits_meraki_streams(clean_db):
    _event("meraki", "IDS Alert", NOW - timedelta(minutes=5))
    _event("meraki", "firewall", NOW - timedelta(minutes=6))
    _event("meraki", "url", NOW - timedelta(minutes=7))
    last = ingestion_buckets(24, NOW)["buckets"][-1]["counts"]
    assert last["meraki"] == 1 and last["meraki_syslog"] == 2

def test_ingestion_ignores_events_outside_window(clean_db):
    _event("defender", "ProcessCreated", NOW - timedelta(hours=30))
    _event("defender", "ProcessCreated", NOW - timedelta(hours=2), 1)
    assert ingestion_buckets(24, NOW)["total"] == 1
    assert ingestion_buckets(168, NOW)["total"] == 2
    assert len(ingestion_buckets(168, NOW)["buckets"]) == 168

def test_ingestion_route_rejects_other_hours(clean_db):
    headers = register_and_login("ing_analyst")
    set_role("ing_analyst", "analyst")
    r = client.get("/stats/ingestion", headers=headers, params={"hours": 12})
    assert r.status_code == 400
    assert r.json()["detail"] == "hours must be 24 or 168"
    ok = client.get("/stats/ingestion", headers=headers, params={"hours": 168})
    assert ok.status_code == 200 and len(ok.json()["buckets"]) == 168

def test_ingestion_route_forbidden_for_viewer(clean_db):
    headers = register_and_login("ing_viewer")
    set_role("ing_viewer", "viewer")
    assert client.get("/stats/ingestion", headers=headers).status_code == 403
