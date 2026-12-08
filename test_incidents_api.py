from datetime import datetime, timezone
from fastapi.testclient import TestClient
from sqlmodel import Session, select
from database import engine
from models import Incident, Finding, IncidentFinding, Rule, User
from main import app

client = TestClient(app)

def register_and_login(username: str, password: str = "testpass123"):
    client.post("/register", json={"username": username, "email": f"{username}@example.com", "password": password})
    token = client.post("/login", json={"username": username, "password": password}).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}

def set_role(username: str, role: str):
    with Session(engine) as session:
        user = session.exec(select(User).where(User.username == username)).first()
        user.role = role
        session.add(user)
        session.commit()

def _make_incident_with_finding(status="open"):
    with Session(engine) as session:
        if not session.exec(select(Rule).where(Rule.rule_id == "AUTH-001")).first():
            session.add(Rule(rule_id="AUTH-001", title="x", logsource={}, selections={}, condition={}, severity="medium"))
            session.commit()

        finding = Finding(
            rule_id="AUTH-001", rule_version=1, severity="medium", identity_id=None, src_ip=None, hostname=None,
            evidence_event_ids=[1], explanation="x", occurred_at=datetime.now(timezone.utc),
        )
        session.add(finding)
        incident = Incident(title="x", status=status, first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc))
        session.add(incident)
        session.commit()
        session.refresh(finding)
        session.refresh(incident)

        session.add(IncidentFinding(incident_id=incident.id, finding_id=finding.id))
        session.commit()
        return incident.id

def _link_finding(incident_id: int, severity: str):
    with Session(engine) as session:
        finding = Finding(rule_id="AUTH-001", rule_version=1, severity=severity, evidence_event_ids=[2], explanation="x", occurred_at=datetime.now(timezone.utc))
        session.add(finding)
        session.commit()
        session.refresh(finding)
        session.add(IncidentFinding(incident_id=incident_id, finding_id=finding.id))
        session.commit()

# nothing ever wrote incident.risk_score, so every incident rendered "Low": the badge comes from its worst alert
def test_incident_severity_is_its_most_severe_finding(clean_db):
    incident_id = _make_incident_with_finding()
    _link_finding(incident_id, "high")
    quiet_id = _make_incident_with_finding()
    headers = register_and_login("inc_sev1")

    listed = {i["id"]: i["severity"] for i in client.get("/incidents", headers=headers).json()}
    assert listed == {incident_id: "high", quiet_id: "medium"}
    assert client.get(f"/incidents/{incident_id}", headers=headers).json()["incident"]["severity"] == "high"
    patched = client.patch(f"/incidents/{quiet_id}", headers=headers, json={"status": "investigating"}).json()
    assert patched["severity"] == "medium"

def test_get_incidents_filters_by_status(clean_db):
    _make_incident_with_finding(status="open")
    _make_incident_with_finding(status="resolved")
    headers = register_and_login("inc_analyst1")

    r = client.get("/incidents?status=open", headers=headers)

    assert r.status_code == 200
    assert len(r.json()) == 1

def test_patch_incident_status_closes_it(clean_db):
    incident_id = _make_incident_with_finding()
    headers = register_and_login("inc_analyst2")

    r = client.patch(f"/incidents/{incident_id}", headers=headers, json={"status": "resolved"})
    assert r.status_code == 200

    follow_up = client.get(f"/incidents/{incident_id}", headers=headers)
    assert follow_up.json()["incident"]["status"] == "resolved"

def test_patch_incident_invalid_status_returns_400(clean_db):
    incident_id = _make_incident_with_finding()
    headers = register_and_login("inc_analyst3")

    r = client.patch(f"/incidents/{incident_id}", headers=headers, json={"status": "not-a-status"})

    assert r.status_code == 400

def test_patch_incident_assigns_user(clean_db):
    incident_id = _make_incident_with_finding()
    headers = register_and_login("inc_analyst4")
    me = client.get("/auth/me", headers=headers).json()

    r = client.patch(f"/incidents/{incident_id}", headers=headers, json={"assigned_user_id": me["id"]})

    assert r.status_code == 200
    assert r.json()["assigned_user_id"] == me["id"]

def test_get_incident_detail_serializes_finding_with_null_scope_fields(clean_db):
    incident_id = _make_incident_with_finding()
    headers = register_and_login("inc_analyst5")

    r = client.get(f"/incidents/{incident_id}", headers=headers)

    assert r.status_code == 200
    finding = r.json()["findings"][0]
    assert finding["identity_id"] is None
    assert finding["src_ip"] is None

def test_patch_incident_on_missing_incident_returns_404(clean_db):
    headers = register_and_login("inc_analyst6")

    r = client.patch("/incidents/999999", headers=headers, json={"status": "resolved"})

    assert r.status_code == 404

def test_patch_incident_with_empty_body_returns_200_not_500(clean_db):
    incident_id = _make_incident_with_finding()
    headers = register_and_login("inc_analyst7")

    r = client.patch(f"/incidents/{incident_id}", headers=headers, json={})

    assert r.status_code == 200

def test_patch_incident_can_unassign_with_explicit_null(clean_db):
    incident_id = _make_incident_with_finding()
    headers = register_and_login("inc_analyst8")
    me = client.get("/auth/me", headers=headers).json()
    client.patch(f"/incidents/{incident_id}", headers=headers, json={"assigned_user_id": me["id"]})

    r = client.patch(f"/incidents/{incident_id}", headers=headers, json={"assigned_user_id": None})

    assert r.status_code == 200
    assert r.json()["assigned_user_id"] is None

def test_patch_incident_with_unknown_assignee_returns_400_not_500(clean_db):
    incident_id = _make_incident_with_finding()
    headers = register_and_login("inc_analyst9")

    r = client.patch(f"/incidents/{incident_id}", headers=headers, json={"assigned_user_id": 999999})

    assert r.status_code == 400

def test_patch_incident_status_change_writes_audit_log(clean_db):
    incident_id = _make_incident_with_finding()
    headers = register_and_login("inc_analyst10")
    set_role("inc_analyst10", "admin")

    client.patch(f"/incidents/{incident_id}", headers=headers, json={"status": "resolved"})

    r = client.get(f"/audit-logs?resource_type=incident", headers=headers)
    assert r.status_code == 200
    matching = [log for log in r.json() if log["resource_id"] == incident_id and log["action"] == "incident.status_changed"]
    assert len(matching) == 1
    assert matching[0]["details"] == {"from": "open", "to": "resolved"}

def test_patch_incident_assignee_change_writes_audit_log(clean_db):
    incident_id = _make_incident_with_finding()
    headers = register_and_login("inc_analyst11")
    set_role("inc_analyst11", "admin")
    me = client.get("/auth/me", headers=headers).json()

    client.patch(f"/incidents/{incident_id}", headers=headers, json={"assigned_user_id": me["id"]})

    r = client.get(f"/audit-logs?resource_type=incident", headers=headers)
    matching = [log for log in r.json() if log["resource_id"] == incident_id and log["action"] == "incident.reassigned"]
    assert len(matching) == 1
    assert matching[0]["details"] == {"from": None, "to": me["id"]}
