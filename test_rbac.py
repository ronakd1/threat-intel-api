from datetime import datetime, timezone
from fastapi.testclient import TestClient
from sqlmodel import Session, select
from database import engine, get_user_by_username, upsert_indicator, update_indicator_risk_score, list_alerts
from models import User
from main import app, process_security_event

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

def test_new_account_defaults_to_analyst_role(clean_db):
    register_and_login("rbac_user1")
    user = get_user_by_username("rbac_user1")
    assert user.role == "analyst"

def test_viewer_cannot_patch_alerts(clean_db):
    headers = register_and_login("rbac_viewer")
    set_role("rbac_viewer", "viewer")

    r = client.patch("/alerts/1", json={"status": "resolved"}, headers=headers)

    assert r.status_code == 403

def test_viewer_can_still_access_viewer_level_routes(clean_db):
    headers = register_and_login("rbac_viewer2")
    set_role("rbac_viewer2", "viewer")

    r = client.get("/indicators", headers=headers)

    assert r.status_code == 200

def test_analyst_can_access_viewer_level_routes(clean_db):
    headers = register_and_login("rbac_analyst")

    r = client.get("/indicators", headers=headers)

    assert r.status_code == 200

def test_admin_can_access_analyst_level_routes(clean_db):
    headers = register_and_login("rbac_admin")
    set_role("rbac_admin", "admin")

    r = client.get("/alerts", headers=headers)

    assert r.status_code == 200

def test_analyst_can_view_system_wide_audit_logs_is_forbidden(clean_db):
    headers = register_and_login("rbac_analyst2")

    r = client.get("/audit-logs", headers=headers)

    assert r.status_code == 403

def test_admin_can_view_system_wide_audit_logs(clean_db):
    headers = register_and_login("rbac_admin2")
    set_role("rbac_admin2", "admin")

    r = client.get("/audit-logs", headers=headers)

    assert r.status_code == 200

def test_viewer_can_list_sources(clean_db):
    headers = register_and_login("source_viewer")
    set_role("source_viewer", "viewer")
    r = client.get("/sources", headers=headers)
    assert r.status_code == 200

def test_get_alert_detail_includes_event_and_indicator_ids(clean_db):
    now = datetime.now(timezone.utc)
    indicator = upsert_indicator("ipv4", "1.2.3.4", now)
    update_indicator_risk_score(indicator.id, risk_score=100, score_version=1)
    process_security_event("synthetic", "evt-1", now, "network_connection", "lab-vm-01", {"destination_ip": "1.2.3.4"})
    alert_id = list_alerts()[0].id

    headers = register_and_login("alert_detail_viewer")
    r = client.get(f"/alerts/{alert_id}", headers=headers)
    assert r.status_code == 200
    body = r.json()
    assert "event_id" in body
    assert "indicator_id" in body

def test_search_indicators_includes_severity(clean_db):
    now = datetime.now(timezone.utc)
    indicator = upsert_indicator("ipv4", "93.184.216.34", now)
    update_indicator_risk_score(indicator.id, risk_score=85, score_version=1)

    headers = register_and_login("severity_viewer")
    r = client.get("/indicators", headers=headers)

    assert r.status_code == 200
    body = next(i for i in r.json() if i["canonical_value"] == "93.184.216.34")
    assert body["severity"] == "Critical"

def test_indicator_findings_route_is_not_shadowed_by_indicator_id_route(clean_db):
    now = datetime.now(timezone.utc)
    indicator = upsert_indicator("ipv4", "5.5.5.5", now)
    update_indicator_risk_score(indicator.id, risk_score=90, score_version=1)

    headers = register_and_login("findings_viewer")
    r = client.get("/indicators/findings", headers=headers)

    assert r.status_code == 200
    assert any(f["canonical_value"] == "5.5.5.5" for f in r.json())

def test_stats_viewer_gets_null_open_alerts_count(clean_db):
    headers = register_and_login("stats_viewer")
    set_role("stats_viewer", "viewer")

    r = client.get("/stats", headers=headers)

    assert r.status_code == 200
    body = r.json()
    assert body["open_alerts_count"] is None
    assert isinstance(body["indicators_count"], int)
    assert isinstance(body["sources_count"], int)

def test_stats_analyst_gets_real_open_alerts_count(clean_db):
    now = datetime.now(timezone.utc)
    indicator = upsert_indicator("ipv4", "6.6.6.6", now)
    update_indicator_risk_score(indicator.id, risk_score=90, score_version=1)
    process_security_event("synthetic", "evt-stats-1", now, "network_connection", "lab-vm-01", {"destination_ip": "6.6.6.6"})

    headers = register_and_login("stats_analyst")
    r = client.get("/stats", headers=headers)

    assert r.status_code == 200
    assert r.json()["open_alerts_count"] == 1

def test_viewer_cannot_list_users(clean_db):
    headers = register_and_login("user_list_viewer")
    set_role("user_list_viewer", "viewer")
    r = client.get("/users", headers=headers)
    assert r.status_code == 403

def test_analyst_can_list_users(clean_db):
    headers = register_and_login("user_list_analyst")
    r = client.get("/users", headers=headers)
    assert r.status_code == 200
    assert any(u["username"] == "user_list_analyst" for u in r.json())

def test_auth_me_returns_current_user(clean_db):
    headers = register_and_login("me_test_user")
    r = client.get("/auth/me", headers=headers)
    assert r.status_code == 200
    body = r.json()
    assert body["username"] == "me_test_user"
    assert body["role"] == "analyst"
    assert "hashed_password" not in body
