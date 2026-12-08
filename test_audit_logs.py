from datetime import datetime, timezone
from database import insert_audit_log, list_audit_logs, insert_security_event, upsert_indicator, insert_match, create_alert
from main import change_alert_status, assign_alert
from sqlmodel import Session
from database import engine
from models import User

def _actor():
    with Session(engine) as session:
        user = User(username="audit_actor", email="audit_actor@example.com", hashed_password="x")
        session.add(user)
        session.commit()
        session.refresh(user)
        return user.id

def test_insert_audit_log_creates_a_row(clean_db):
    log = insert_audit_log(actor_id=_actor(), action="alert.status_changed", resource_type="alert", resource_id=5, details={"from": "open", "to": "resolved"})

    assert log.id is not None
    assert log.action == "alert.status_changed"
    assert log.details == {"from": "open", "to": "resolved"}

def test_insert_audit_log_never_dedupes(clean_db):
    actor_id = _actor()
    first = insert_audit_log(actor_id=actor_id, action="alert.status_changed", resource_type="alert", resource_id=5, details={"from": "open", "to": "resolved"})
    second = insert_audit_log(actor_id=actor_id, action="alert.status_changed", resource_type="alert", resource_id=5, details={"from": "open", "to": "resolved"})

    assert second.id != first.id

def test_list_audit_logs_filters_by_resource(clean_db):
    actor_id = _actor()
    insert_audit_log(actor_id=actor_id, action="alert.status_changed", resource_type="alert", resource_id=5, details={})
    insert_audit_log(actor_id=actor_id, action="alert.status_changed", resource_type="alert", resource_id=6, details={})

    results = list_audit_logs(resource_type="alert", resource_id=5)

    assert len(results) == 1
    assert results[0].resource_id == 5

def _make_alert(clean_db):
    now = datetime.now(timezone.utc)
    event = insert_security_event("synthetic", "evt-1", now, "network_connection", "lab-vm-01", {"destination_ip": "1.2.3.4"})
    indicator = upsert_indicator("ipv4", "1.2.3.4", now)
    match = insert_match(event.id, indicator.id, "destination_ip", risk_snapshot=100)
    return create_alert(match.id, severity="Critical")

def test_change_alert_status_updates_status_and_logs_it(clean_db):
    alert = _make_alert(clean_db)
    actor_id = _actor()

    updated = change_alert_status(alert.id, "resolved", actor_id=actor_id)

    assert updated.status == "resolved"
    logs = list_audit_logs(resource_type="alert", resource_id=alert.id)
    assert len(logs) == 1
    assert logs[0].action == "alert.status_changed"
    assert logs[0].details == {"from": "open", "to": "resolved"}
    assert logs[0].actor_id == actor_id

def test_assign_alert_updates_assignee_and_logs_it(clean_db):
    from sqlmodel import Session
    from database import engine
    from models import User

    alert = _make_alert(clean_db)

    with Session(engine) as session:
        assignee = User(username="senior_analyst", email="senior@example.com", hashed_password="x")
        session.add(assignee)
        session.commit()
        session.refresh(assignee)
        assignee_id = assignee.id

    updated = assign_alert(alert.id, assigned_user_id=assignee_id, actor_id=_actor())

    assert updated.assigned_user_id == assignee_id
    logs = list_audit_logs(resource_type="alert", resource_id=alert.id)
    assert len(logs) == 1
    assert logs[0].action == "alert.reassigned"
    assert logs[0].details == {"from": None, "to": assignee_id}
