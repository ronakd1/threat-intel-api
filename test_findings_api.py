from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
from sqlmodel import Session, select
from database import engine, list_audit_logs, list_findings, count_findings_to_triage
from models import Incident, Finding, IncidentFinding, Rule
from main import app
from test_incidents_api import register_and_login, set_role

client = TestClient(app)
BASE = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)

def _finding(status: str = "open", minutes: int = 0, rule_id: str = "AUTH-001"):
    with Session(engine) as session:
        if not session.exec(select(Rule).where(Rule.rule_id == rule_id)).first():
            session.add(Rule(rule_id=rule_id, title=f"{rule_id} title", logsource={}, selections={}, condition={}, severity="medium"))
            session.commit()
        finding = Finding(rule_id=rule_id, rule_version=1, severity="medium", evidence_event_ids=[1], explanation="x",
                          occurred_at=BASE + timedelta(minutes=minutes), status=status)
        session.add(finding)
        session.commit()
        session.refresh(finding)
        return finding

def _link(incident_status: str, *findings):
    with Session(engine) as session:
        incident = Incident(title="x", status=incident_status, first_seen=BASE, last_seen=BASE)
        session.add(incident)
        session.commit()
        session.refresh(incident)
        for finding in findings:
            session.add(IncidentFinding(incident_id=incident.id, finding_id=finding.id))
        session.commit()
        return incident.id

def _analyst(name: str):
    headers = register_and_login(name)
    set_role(name, "analyst")
    return headers

def _status(finding_id: int) -> str:
    with Session(engine) as session:
        return session.get(Finding, finding_id).status

# the alert detail view links to the alert's incident and names the user instead of "identity #19"
def test_findings_carry_incident_id_and_username(clean_db):
    from models import Identity
    with Session(engine) as session:
        identity = Identity(external_id="S-1-5-21-1", username="mary.smith", display_name="Mary Smith")
        session.add(identity)
        session.commit()
        session.refresh(identity)
        identity_id = identity.id
    linked, loose = _finding(minutes=1), _finding()
    with Session(engine) as session:
        row = session.get(Finding, linked.id)
        row.identity_id = identity_id
        session.add(row)
        session.commit()
    incident_id = _link("open", linked)
    headers = _analyst("tri_detail")

    listed = {f["id"]: f for f in client.get("/findings?unlinked=false", headers=headers).json()}
    assert (listed[linked.id]["incident_id"], listed[linked.id]["username"]) == (incident_id, "mary.smith")
    assert (listed[loose.id]["incident_id"], listed[loose.id]["username"]) == (None, None)
    patched = client.patch(f"/findings/{linked.id}", headers=headers, json={"status": "acknowledged"}).json()
    assert (patched["incident_id"], patched["username"]) == (incident_id, "mary.smith")

# an alert acknowledged or resolved by mistake can be put back in the queue
def test_reopen_finding_audited(clean_db):
    finding = _finding(status="resolved")
    r = client.patch(f"/findings/{finding.id}", headers=_analyst("tri_reopen"), json={"status": "open"})
    assert r.status_code == 200 and r.json()["status"] == "open"
    logs = list_audit_logs(resource_type="finding", resource_id=finding.id)
    assert [(l.action, l.details) for l in logs] == [("finding.status_changed", {"from": "resolved", "to": "open"})]

def test_new_findings_start_open(clean_db):
    assert _finding().status == "open"

def test_patch_finding_status_audited(clean_db):
    finding = _finding()
    r = client.patch(f"/findings/{finding.id}", headers=_analyst("tri_a1"), json={"status": "acknowledged"})
    assert r.status_code == 200
    assert r.json()["status"] == "acknowledged"
    assert r.json()["rule_title"] == "AUTH-001 title"
    logs = list_audit_logs(resource_type="finding", resource_id=finding.id)
    assert [(l.action, l.details) for l in logs] == [("finding.status_changed", {"from": "open", "to": "acknowledged"})]

def test_patch_finding_invalid_status_400(clean_db):
    finding = _finding()
    r = client.patch(f"/findings/{finding.id}", headers=_analyst("tri_a2"), json={"status": "closed"})
    assert r.status_code == 400
    assert r.json()["detail"] == "invalid finding status"

def test_patch_finding_unknown_404(clean_db):
    r = client.patch("/findings/9999", headers=_analyst("tri_a3"), json={"status": "resolved"})
    assert r.status_code == 404
    assert r.json()["detail"] == "finding not found"

def test_patch_finding_unknown_assignee_400(clean_db):
    finding = _finding()
    r = client.patch(f"/findings/{finding.id}", headers=_analyst("tri_a4"), json={"assigned_user_id": 99999})
    assert r.status_code == 400
    assert r.json()["detail"] == "assigned user not found"

def test_viewer_cannot_patch_finding(clean_db):
    finding = _finding()
    headers = register_and_login("tri_viewer")
    set_role("tri_viewer", "viewer")
    assert client.patch(f"/findings/{finding.id}", headers=headers, json={"status": "resolved"}).status_code == 403

def test_resolving_incident_resolves_its_findings_and_audits(clean_db):
    first, second = _finding(), _finding(status="acknowledged")
    incident_id = _link("open", first, second)
    r = client.patch(f"/incidents/{incident_id}", headers=_analyst("tri_a5"), json={"status": "resolved"})
    assert r.status_code == 200
    assert _status(first.id) == "resolved" and _status(second.id) == "resolved"
    assert list_audit_logs(resource_type="finding", resource_id=second.id)[0].details == {"from": "acknowledged", "to": "resolved", "via_incident": incident_id}

def test_false_positive_not_overwritten_by_incident_resolve(clean_db):
    dismissed = _finding(status="false_positive")
    incident_id = _link("open", dismissed)
    client.patch(f"/incidents/{incident_id}", headers=_analyst("tri_a6"), json={"status": "resolved"})
    assert _status(dismissed.id) == "false_positive"
    assert list_audit_logs(resource_type="finding", resource_id=dismissed.id) == []

def test_list_findings_filters_status_and_paginates(clean_db):
    for i in range(5):
        _finding(minutes=i)
    _finding(status="resolved", minutes=10)
    open_page = list_findings(statuses=["open"], unlinked=False, limit=2, offset=1)
    assert [f["occurred_at"] for f in open_page] == [BASE + timedelta(minutes=3), BASE + timedelta(minutes=2)]
    assert [f["status"] for f in list_findings(statuses=["resolved"], unlinked=False, limit=50, offset=0)] == ["resolved"]

def test_findings_route_default_still_unlinked_only(clean_db):
    linked, loose = _finding(), _finding(minutes=1)
    _link("open", linked)
    headers = _analyst("tri_a7")
    assert [f["id"] for f in client.get("/findings", headers=headers).json()] == [loose.id]
    both = client.get("/findings", headers=headers, params={"unlinked": "false", "status": "open,acknowledged"}).json()
    assert {f["id"] for f in both} == {linked.id, loose.id}

def test_findings_route_caps_limit(clean_db):
    for i in range(3):
        _finding(minutes=i)
    r = client.get("/findings", headers=_analyst("tri_a8"), params={"unlinked": "false", "limit": 500})
    assert r.status_code == 200

def test_stats_open_findings_count_counts_open_and_acknowledged(clean_db):
    _finding(), _finding(status="acknowledged"), _finding(status="resolved"), _finding(status="false_positive")
    assert count_findings_to_triage() == 2
    assert client.get("/stats", headers=_analyst("tri_a9")).json()["open_findings_count"] == 2
    viewer = register_and_login("tri_viewer2")
    set_role("tri_viewer2", "viewer")
    assert client.get("/stats", headers=viewer).json()["open_findings_count"] is None
