from fastapi.testclient import TestClient
import main
from main import app
from test_rules_api import register_and_login, set_role

client = TestClient(app)

def test_config_returns_org_name_and_simulated(clean_db, monkeypatch):
    monkeypatch.setattr(main, "ORG_NAME", "Lincoln High")
    monkeypatch.setattr(main, "SIMULATED_ENVIRONMENT", False)
    headers = register_and_login("cfg_viewer")
    set_role("cfg_viewer", "viewer")
    r = client.get("/config", headers=headers)
    assert r.status_code == 200
    assert r.json() == {"org_name": "Lincoln High", "simulated": False}

def test_config_requires_login():
    assert client.get("/config").status_code in (401, 403)
