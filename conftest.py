import pytest
from sqlalchemy import text
from sqlmodel import Session
from database import engine

@pytest.fixture
def clean_db():
    with Session(engine) as session:
        session.exec(text("TRUNCATE audit_logs, relationships, alerts, matches, incident_findings, incidents, findings, rule_deployments, rules, normalized_events, security_events, observations, indicators, sources, identities, devices, dhcp_leases, connector_state RESTART IDENTITY CASCADE"))
        session.commit()
    yield
