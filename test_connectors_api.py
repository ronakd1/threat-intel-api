from datetime import datetime, timedelta, timezone
from unittest.mock import patch
import pytest
import requests
from fastapi.testclient import TestClient
from database import get_or_create_connector_state, update_connector_cursor, record_connector_failure, set_connector_enabled, list_connector_status, overall_health, insert_security_event, insert_normalized_event
from main import app
from tasks import poll_defender_connector
from test_rules_api import register_and_login, set_role

client = TestClient(app)
NOW = datetime(2026, 12, 8, 15, 0, tzinfo=timezone.utc)

def _status(source: str):
    return next(s for s in list_connector_status(NOW) if s["source"] == source)

def test_disabled_connector_poll_does_not_fetch(clean_db):
    set_connector_enabled("defender", False)
    with patch("connectors.requests.get", side_effect=AssertionError("fetched while disabled")):
        assert poll_defender_connector() == {"skipped": "disabled"}
    assert get_or_create_connector_state("defender").last_polled_at is None

def test_poll_failure_increments_failures_and_reraises(clean_db):
    with patch("connectors.requests.get", side_effect=requests.ConnectionError("simulator down")):
        with pytest.raises(requests.ConnectionError):
            poll_defender_connector()
        with pytest.raises(requests.ConnectionError):
            poll_defender_connector()
    state = get_or_create_connector_state("defender")
    assert state.consecutive_failures == 2
    assert state.last_polled_at is not None
    assert state.last_success_at is None

# celery's json result backend rejected the NormalizedEvent objects the poll used to return
def test_poll_with_events_returns_json_serializable_summary(clean_db):
    import json
    from simulator import live
    inventory = live.live_inventory(1, NOW)
    events, cursor = live.page("defender", None, 20, NOW, inventory)
    assert events
    with patch("connectors.DefenderConnector.fetch", return_value={"events": events, "next_cursor": cursor}):
        result = poll_defender_connector()
    json.dumps(result)
    assert result["ingested"] == len(events)
    assert get_or_create_connector_state("defender").cursor == cursor

# a retry skips already-stored events as duplicates, so a poll that dies mid-evaluation must not have stored
# the rest of its batch unevaluated
def test_retry_after_failed_evaluation_evaluates_the_rest_of_the_batch(clean_db):
    from simulator import live
    inventory = live.live_inventory(1, NOW)
    events, cursor = live.page("defender", None, 20, NOW, inventory)
    assert len(events) >= 5
    evaluated = []
    def flaky(event):
        if len(evaluated) == 1 and not getattr(flaky, "failed", False):
            flaky.failed = True
            raise RuntimeError("db hiccup")
        evaluated.append(event.id)
        return []
    with patch("connectors.DefenderConnector.fetch", return_value={"events": events, "next_cursor": cursor}), patch("tasks.evaluate_rules_for_event", side_effect=flaky):
        with pytest.raises(RuntimeError):
            poll_defender_connector()
        poll_defender_connector()
    # at most the one event in flight when evaluation failed goes unevaluated
    assert len(set(evaluated)) >= len(events) - 1

def test_successful_poll_resets_failures(clean_db):
    record_connector_failure("ad")
    record_connector_failure("ad")
    update_connector_cursor("ad", "5")
    state = get_or_create_connector_state("ad")
    assert state.consecutive_failures == 0
    assert state.last_success_at is not None

def test_status_lists_all_four_streams_before_any_poll(clean_db):
    statuses = list_connector_status(NOW)
    assert [s["source"] for s in statuses] == ["ad", "defender", "meraki", "meraki_syslog"]
    assert _status("meraki_syslog")["name"] == "Cisco Meraki · syslog"
    assert all(s["enabled"] for s in statuses)

def test_health_healthy_degraded_disabled(clean_db):
    for source in ("ad", "defender", "meraki"):
        update_connector_cursor(source, "1")
    record_connector_failure("meraki")
    set_connector_enabled("meraki_syslog", False)
    now = datetime.now(timezone.utc)
    health = {s["source"]: s["health"] for s in list_connector_status(now)}

    assert health == {"ad": "healthy", "defender": "healthy", "meraki": "degraded", "meraki_syslog": "disabled"}
    # no successful poll for over 3 minutes reads as degraded even with zero failures
    assert list_connector_status(now + timedelta(minutes=4))[0]["health"] == "degraded"

def test_overall_degraded_when_one_enabled_connector_failing():
    assert overall_health([{"health": "healthy"}, {"health": "degraded"}, {"health": "disabled"}]) == "degraded"
    assert overall_health([{"health": "healthy"}, {"health": "disabled"}]) == "healthy"
    assert overall_health([{"health": "disabled"}, {"health": "disabled"}]) == "disabled"

def test_lag_comes_from_a_live_position_cursor(clean_db):
    minute = int((NOW - timedelta(minutes=3)).timestamp()) // 60
    update_connector_cursor("ad", f"{minute}:4")
    update_connector_cursor("defender", "17")
    assert _status("ad")["lag_seconds"] == 180
    assert _status("defender")["lag_seconds"] is None

def _event(source: str, event_type: str, time):
    raw = insert_security_event(source, f"{source}-{event_type}-{time.isoformat()}", time, event_type, None, {})
    insert_normalized_event(raw_event_id=raw.id, source=source, category="network_connection", action="connection", outcome="allowed", event_time=time)

def test_syslog_and_api_last_event_at_are_separate(clean_db):
    _event("meraki", "IDS Alert", NOW - timedelta(minutes=30))
    _event("meraki", "firewall", NOW - timedelta(minutes=2))
    _event("meraki", "url", NOW - timedelta(minutes=5))
    assert _status("meraki")["last_event_at"] == NOW - timedelta(minutes=30)
    assert _status("meraki_syslog")["last_event_at"] == NOW - timedelta(minutes=2)
    assert _status("ad")["last_event_at"] is None

def test_get_connectors_as_analyst(clean_db):
    headers = register_and_login("conn_analyst")
    set_role("conn_analyst", "analyst")
    r = client.get("/connectors", headers=headers)
    assert r.status_code == 200
    body = r.json()
    assert body["overall"] in ("healthy", "degraded", "disabled")
    assert len(body["connectors"]) == 4

def test_get_connectors_forbidden_for_viewer(clean_db):
    headers = register_and_login("conn_viewer")
    set_role("conn_viewer", "viewer")
    assert client.get("/connectors", headers=headers).status_code == 403

def test_patch_connector_requires_admin(clean_db):
    headers = register_and_login("conn_analyst2")
    set_role("conn_analyst2", "analyst")
    assert client.patch("/connectors/ad", headers=headers, json={"enabled": False}).status_code == 403

def test_patch_connector_disables_it(clean_db):
    headers = register_and_login("conn_admin")
    set_role("conn_admin", "admin")
    r = client.patch("/connectors/meraki_syslog", headers=headers, json={"enabled": False})
    assert r.status_code == 200
    assert r.json()["enabled"] is False and r.json()["health"] == "disabled"
    assert get_or_create_connector_state("meraki_syslog").enabled is False

def test_patch_unknown_connector_404(clean_db):
    headers = register_and_login("conn_admin2")
    set_role("conn_admin2", "admin")
    r = client.patch("/connectors/splunk", headers=headers, json={"enabled": False})
    assert r.status_code == 404
    assert r.json()["detail"] == "connector not found"
