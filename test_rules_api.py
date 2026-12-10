from fastapi.testclient import TestClient
from database import engine
from sqlmodel import Session, select
from models import User
from main import app
from rules_seed import seed_rules

client = TestClient(app)

def register_and_login(username: str, password: str = "testpass123"):
    client.post("/register", json={"username": username, "email": f"{username}@example.com", "password": password})
    token = client.post("/login", json={"username": username, "password": password}).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}

def set_role(username: str, role: str):
    with Session(engine) as session:
        statement = select(User).where(User.username == username)
        user = session.exec(statement).first()
        user.role = role
        session.add(user)
        session.commit()

def test_get_rules_as_analyst_returns_seeded_batch(clean_db):
    seed_rules()
    headers = register_and_login("rules_analyst")

    r = client.get("/rules", headers=headers)

    assert r.status_code == 200
    assert len(r.json()) == 100

def test_get_rules_requires_authentication(clean_db):
    r = client.get("/rules")

    assert r.status_code in (401, 403)

def test_post_rule_as_analyst_is_forbidden(clean_db):
    headers = register_and_login("rules_analyst2")

    r = client.post("/rules", headers=headers, json={
        "rule_id": "NEW-001", "title": "x", "logsource": {}, "selections": {}, "condition": {},
        "severity": "low", "mitre_tactics": [], "risk_scenario": None,
    })

    assert r.status_code == 403

def test_post_rule_as_admin_creates_rule_with_backfilled_deployment(clean_db):
    headers = register_and_login("rules_admin")
    set_role("rules_admin", "admin")

    r = client.post("/rules", headers=headers, json={
        "rule_id": "NEW-001",
        "title": "A brand new rule",
        "logsource": {"category": "authentication"},
        "selections": {"sel_fail": {"outcome": "failure"}},
        "condition": {"kind": "count_threshold", "selection": "sel_fail", "group_by": "identity_id", "window_minutes": 5, "min_count": 5},
        "severity": "medium",
        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "test",
    })
    assert r.status_code == 200

    detail = client.get("/rules/NEW-001", headers=headers)
    assert detail.status_code == 200
    body = detail.json()
    assert len(body["deployments"]) == 1
    assert body["deployments"][0]["source"] == "ad"

def test_patch_rule_severity_only_does_not_bump_version(clean_db):
    headers = register_and_login("rules_admin2")
    set_role("rules_admin2", "admin")
    client.post("/rules", headers=headers, json={
        "rule_id": "NEW-002", "title": "x", "logsource": {"category": "authentication"},
        "selections": {"sel_fail": {"outcome": "failure"}},
        "condition": {"kind": "count_threshold", "selection": "sel_fail", "group_by": "identity_id", "window_minutes": 5, "min_count": 5},
        "severity": "medium", "mitre_tactics": [], "risk_scenario": None,
    })

    r = client.patch("/rules/NEW-002", headers=headers, json={"severity": "low"})

    assert r.status_code == 200
    assert r.json()["version"] == 1

def test_get_mitre_tactics_returns_distinct_values(clean_db):
    seed_rules()
    headers = register_and_login("rules_analyst3")

    r = client.get("/mitre-tactics", headers=headers)

    assert r.status_code == 200
    assert r.json() == [
        "Command and Control", "Credential Access", "Defense Evasion", "Discovery",
        "Execution", "Exfiltration", "Impact", "Initial Access", "Lateral Movement", "Persistence", "Privilege Escalation",
    ]

def test_untagged_rule_does_not_break_rules_or_tag_endpoints(clean_db):
    headers = register_and_login("rules_admin6")
    set_role("rules_admin6", "admin")
    client.post("/rules", headers=headers, json={
        "rule_id": "UNTAGGED-001", "title": "x", "logsource": {"category": "authentication"},
        "selections": {}, "condition": {}, "severity": "low", "mitre_tactics": [], "risk_scenario": None,
    })

    rules = client.get("/rules", headers=headers)
    tactics = client.get("/mitre-tactics", headers=headers)
    scenarios = client.get("/risk-scenarios", headers=headers)

    assert rules.status_code == 200
    untagged = next(r for r in rules.json() if r["rule_id"] == "UNTAGGED-001")
    assert untagged["mitre_tactics"] == []
    assert untagged["risk_scenario"] is None
    assert tactics.status_code == 200
    assert scenarios.status_code == 200

def test_post_rule_with_non_authentication_category_creates_no_ad_deployment(clean_db):
    headers = register_and_login("rules_admin3")
    set_role("rules_admin3", "admin")

    client.post("/rules", headers=headers, json={
        "rule_id": "NEW-003", "title": "x", "logsource": {"category": "network"},
        "selections": {}, "condition": {"kind": "match", "selection": "x"},
        "severity": "medium", "mitre_tactics": [], "risk_scenario": None,
    })

    detail = client.get("/rules/NEW-003", headers=headers)
    assert detail.json()["deployments"] == []

def test_patch_rule_on_missing_rule_returns_404(clean_db):
    headers = register_and_login("rules_admin4")
    set_role("rules_admin4", "admin")

    r = client.patch("/rules/NO-SUCH-RULE", headers=headers, json={"severity": "low"})

    assert r.status_code == 404

def test_patch_rule_deployment_rejects_deployment_belonging_to_another_rule(clean_db):
    headers = register_and_login("rules_admin5")
    set_role("rules_admin5", "admin")

    client.post("/rules", headers=headers, json={
        "rule_id": "RULE-A", "title": "x", "logsource": {"category": "authentication"},
        "selections": {}, "condition": {}, "severity": "medium", "mitre_tactics": [], "risk_scenario": None,
    })
    client.post("/rules", headers=headers, json={
        "rule_id": "RULE-B", "title": "x", "logsource": {"category": "authentication"},
        "selections": {}, "condition": {}, "severity": "medium", "mitre_tactics": [], "risk_scenario": None,
    })
    rule_a_deployment_id = client.get("/rules/RULE-A", headers=headers).json()["deployments"][0]["id"]

    r = client.patch(f"/rules/RULE-B/deployments/{rule_a_deployment_id}", headers=headers, json={"enabled": False})

    assert r.status_code == 404

def test_post_rule_writes_audit_log(clean_db):
    headers = register_and_login("rules_admin7")
    set_role("rules_admin7", "admin")

    client.post("/rules", headers=headers, json={
        "rule_id": "AUDIT-001", "title": "x", "logsource": {"category": "authentication"},
        "selections": {}, "condition": {}, "severity": "medium", "mitre_tactics": [], "risk_scenario": None,
    })

    r = client.get("/audit-logs?resource_type=rule", headers=headers)
    matching = [log for log in r.json() if log["action"] == "rule.created"]
    assert len(matching) == 1

def test_patch_rule_writes_audit_log(clean_db):
    headers = register_and_login("rules_admin8")
    set_role("rules_admin8", "admin")
    client.post("/rules", headers=headers, json={
        "rule_id": "AUDIT-002", "title": "x", "logsource": {"category": "authentication"},
        "selections": {}, "condition": {}, "severity": "medium", "mitre_tactics": [], "risk_scenario": None,
    })

    client.patch("/rules/AUDIT-002", headers=headers, json={"severity": "low"})

    r = client.get("/audit-logs?resource_type=rule", headers=headers)
    matching = [log for log in r.json() if log["action"] == "rule.updated"]
    assert len(matching) == 1

def test_patch_rule_deployment_writes_audit_log(clean_db):
    headers = register_and_login("rules_admin9")
    set_role("rules_admin9", "admin")
    client.post("/rules", headers=headers, json={
        "rule_id": "AUDIT-003", "title": "x", "logsource": {"category": "authentication"},
        "selections": {}, "condition": {}, "severity": "medium", "mitre_tactics": [], "risk_scenario": None,
    })
    deployment_id = client.get("/rules/AUDIT-003", headers=headers).json()["deployments"][0]["id"]

    client.patch(f"/rules/AUDIT-003/deployments/{deployment_id}", headers=headers, json={"enabled": False})

    r = client.get("/audit-logs?resource_type=rule_deployment", headers=headers)
    matching = [log for log in r.json() if log["action"] == "rule_deployment.toggled"]
    assert len(matching) == 1
