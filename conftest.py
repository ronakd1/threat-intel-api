import os

# must run before anything imports database/config: tests never touch the dev db
os.environ["DATABASE_URL"] = os.getenv("TEST_DATABASE_URL", "postgresql+psycopg://tip:local_dev_password@localhost:5432/tip_test")

import pytest
from sqlalchemy import text
from sqlmodel import Session
from database import engine

@pytest.fixture
def clean_db():
    assert engine.url.database.endswith("_test"), "refusing to truncate a non-test database"
    with Session(engine) as session:
        session.exec(text("TRUNCATE audit_logs, relationships, alerts, matches, incident_findings, incidents, findings, rule_deployments, rules, normalized_events, security_events, observations, indicators, sources, identities, devices, dhcp_leases, connector_state, \"user\" RESTART IDENTITY CASCADE"))
        session.commit()
    yield
