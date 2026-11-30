from datetime import datetime, timezone
from sqlmodel import Session
from database import insert_security_event, find_indicator, upsert_indicator, insert_match, create_alert, get_event_by_id, list_alerts, get_alert_by_id, update_alert_status, update_indicator_risk_score, update_alert_assignee, engine
from models import User
from main import process_security_event

def test_insert_security_event_creates_when_missing(clean_db):
    now = datetime.now(timezone.utc)
    event = insert_security_event("synthetic", "evt-1", now, "network_connection", "lab-vm-01", {"destination_ip": "1.2.3.4"})

    assert event.id is not None
    assert event.source == "synthetic"
    assert event.external_event_id == "evt-1"
    assert event.payload == {"destination_ip": "1.2.3.4"}

def test_insert_security_event_is_idempotent_on_source_and_external_id(clean_db):
    now = datetime.now(timezone.utc)
    first = insert_security_event("synthetic", "evt-1", now, "network_connection", "lab-vm-01", {"destination_ip": "1.2.3.4"})
    second = insert_security_event("synthetic", "evt-1", now, "network_connection", "lab-vm-01", {"destination_ip": "1.2.3.4"})

    assert second.id == first.id

def test_find_indicator_returns_none_when_missing(clean_db):
    assert find_indicator("ipv4", "1.2.3.4") is None

def test_find_indicator_returns_existing_indicator(clean_db):
    created = upsert_indicator("ipv4", "1.2.3.4", datetime.now(timezone.utc))

    found = find_indicator("ipv4", "1.2.3.4")

    assert found.id == created.id

def test_insert_match_creates_when_missing(clean_db):
    now = datetime.now(timezone.utc)
    event = insert_security_event("synthetic", "evt-1", now, "network_connection", "lab-vm-01", {"destination_ip": "1.2.3.4"})
    indicator = upsert_indicator("ipv4", "1.2.3.4", now)

    match = insert_match(event.id, indicator.id, "destination_ip", risk_snapshot=100)

    assert match.id is not None
    assert match.event_id == event.id
    assert match.indicator_id == indicator.id
    assert match.risk_snapshot == 100

def test_insert_match_is_idempotent_on_event_indicator_and_field(clean_db):
    now = datetime.now(timezone.utc)
    event = insert_security_event("synthetic", "evt-1", now, "network_connection", "lab-vm-01", {"destination_ip": "1.2.3.4"})
    indicator = upsert_indicator("ipv4", "1.2.3.4", now)

    first = insert_match(event.id, indicator.id, "destination_ip", risk_snapshot=100)
    second = insert_match(event.id, indicator.id, "destination_ip", risk_snapshot=100)

    assert second.id == first.id

def test_create_alert_creates_when_missing(clean_db):
    now = datetime.now(timezone.utc)
    event = insert_security_event("synthetic", "evt-1", now, "network_connection", "lab-vm-01", {"destination_ip": "1.2.3.4"})
    indicator = upsert_indicator("ipv4", "1.2.3.4", now)
    match = insert_match(event.id, indicator.id, "destination_ip", risk_snapshot=100)

    alert = create_alert(match.id, severity="Critical")

    assert alert.id is not None
    assert alert.match_id == match.id
    assert alert.severity == "Critical"
    assert alert.status == "open"

def test_create_alert_is_idempotent_on_match_id(clean_db):
    now = datetime.now(timezone.utc)
    event = insert_security_event("synthetic", "evt-1", now, "network_connection", "lab-vm-01", {"destination_ip": "1.2.3.4"})
    indicator = upsert_indicator("ipv4", "1.2.3.4", now)
    match = insert_match(event.id, indicator.id, "destination_ip", risk_snapshot=100)

    first = create_alert(match.id, severity="Critical")
    second = create_alert(match.id, severity="Critical")

    assert second.id == first.id

def test_get_event_by_id_returns_none_when_missing(clean_db):
    assert get_event_by_id(999) is None

def test_get_event_by_id_returns_the_event(clean_db):
    now = datetime.now(timezone.utc)
    created = insert_security_event("synthetic", "evt-1", now, "network_connection", "lab-vm-01", {"destination_ip": "1.2.3.4"})

    found = get_event_by_id(created.id)

    assert found.id == created.id

def test_list_alerts_filters_by_status(clean_db):
    now = datetime.now(timezone.utc)
    event = insert_security_event("synthetic", "evt-1", now, "network_connection", "lab-vm-01", {"destination_ip": "1.2.3.4"})
    indicator = upsert_indicator("ipv4", "1.2.3.4", now)
    match = insert_match(event.id, indicator.id, "destination_ip", risk_snapshot=100)
    create_alert(match.id, severity="Critical")

    assert len(list_alerts(status="open")) == 1
    assert len(list_alerts(status="resolved")) == 0

def test_update_alert_status_changes_status(clean_db):
    now = datetime.now(timezone.utc)
    event = insert_security_event("synthetic", "evt-1", now, "network_connection", "lab-vm-01", {"destination_ip": "1.2.3.4"})
    indicator = upsert_indicator("ipv4", "1.2.3.4", now)
    match = insert_match(event.id, indicator.id, "destination_ip", risk_snapshot=100)
    alert = create_alert(match.id, severity="Critical")

    updated = update_alert_status(alert.id, status="resolved")

    assert updated.status == "resolved"

def test_update_alert_assignee_changes_assignee(clean_db):
    now = datetime.now(timezone.utc)
    event = insert_security_event("synthetic", "evt-1", now, "network_connection", "lab-vm-01", {"destination_ip": "1.2.3.4"})
    indicator = upsert_indicator("ipv4", "1.2.3.4", now)
    match = insert_match(event.id, indicator.id, "destination_ip", risk_snapshot=100)
    alert = create_alert(match.id, severity="Critical")

    with Session(engine) as session:
        user = User(username="assignee1", email="assignee1@example.com", hashed_password="x")
        session.add(user)
        session.commit()
        session.refresh(user)
        user_id = user.id

    updated = update_alert_assignee(alert.id, assigned_user_id=user_id)

    assert updated.assigned_user_id == user_id

def test_process_security_event_creates_alert_when_destination_ip_matches_known_indicator(clean_db):
    now = datetime.now(timezone.utc)
    indicator = upsert_indicator("ipv4", "1.2.3.4", now)
    indicator = update_indicator_risk_score(indicator.id, risk_score=100, score_version=1)

    event = process_security_event("synthetic", "evt-1", now, "network_connection", "lab-vm-01", {"destination_ip": "1.2.3.4"})

    alerts = list_alerts(status="open")
    assert len(alerts) == 1
    assert alerts[0].severity == "Critical"

def test_process_security_event_creates_no_alert_when_ip_is_unknown(clean_db):
    now = datetime.now(timezone.utc)
    process_security_event("synthetic", "evt-1", now, "network_connection", "lab-vm-01", {"destination_ip": "9.9.9.9"})

    assert list_alerts() == []

def test_process_security_event_creates_no_alert_when_indicator_score_is_null(clean_db):
    now = datetime.now(timezone.utc)
    upsert_indicator("ipv4", "1.2.3.4", now)

    process_security_event("synthetic", "evt-1", now, "network_connection", "lab-vm-01", {"destination_ip": "1.2.3.4"})

    assert list_alerts() == []

def test_process_security_event_replay_does_not_duplicate_alert(clean_db):
    now = datetime.now(timezone.utc)
    indicator = upsert_indicator("ipv4", "1.2.3.4", now)
    update_indicator_risk_score(indicator.id, risk_score=100, score_version=1)

    process_security_event("synthetic", "evt-1", now, "network_connection", "lab-vm-01", {"destination_ip": "1.2.3.4"})
    process_security_event("synthetic", "evt-1", now, "network_connection", "lab-vm-01", {"destination_ip": "1.2.3.4"})

    assert len(list_alerts()) == 1
