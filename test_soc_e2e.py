from datetime import datetime, timezone
from sqlmodel import Session, select
from database import engine, upsert_identity, upsert_device
from models import Finding, Incident, IncidentFinding
from simulator.inventory import generate_inventory
from simulator.ad_events import generate_benign_ad_events, inject_failed_login_burst_scenario
from connectors import ingest_ad_events
from rule_engine import evaluate_rules_for_event
from rules_seed import seed_rules

SEED = 42
START_TIME = datetime(2026, 1, 1, tzinfo=timezone.utc)

def test_rule_engine_against_realistic_ad_replay(clean_db):
    identities, devices = generate_inventory(SEED)
    for identity in identities:
        upsert_identity(identity["external_id"], identity["username"], identity["display_name"])
    for device in devices:
        upsert_device(device["external_id"], device["hostname"], device["device_type"])

    events = generate_benign_ad_events(SEED, identities, devices, count=1000, start_time=START_TIME)
    events = inject_failed_login_burst_scenario(events, SEED, identities, devices, at_index=len(events) // 2)
    events.sort(key=lambda e: datetime.fromisoformat(e["TimeCreated"]))

    seed_rules()

    for raw_event in events:
        result = ingest_ad_events([raw_event])
        for normalized_event in result["normalized_events"]:
            evaluate_rules_for_event(normalized_event)

    with Session(engine) as session:
        findings = session.exec(select(Finding)).all()
        incidents = session.exec(select(Incident)).all()
        links = session.exec(select(IncidentFinding)).all()

    auth_001_findings = [f for f in findings if f.rule_id == "AUTH-001"]
    auth_002_findings = [f for f in findings if f.rule_id == "AUTH-002"]
    other_findings = [f for f in findings if f.rule_id not in ("AUTH-001", "AUTH-002")]

    assert len(auth_001_findings) == 1
    assert len(auth_002_findings) == 1
    assert other_findings == []

    scenario_identity_id = auth_001_findings[0].identity_id
    assert scenario_identity_id is not None
    assert auth_002_findings[0].identity_id == scenario_identity_id

    assert len(incidents) == 1
    linked_finding_ids = {link.finding_id for link in links}
    assert auth_001_findings[0].id in linked_finding_ids
    assert auth_002_findings[0].id in linked_finding_ids
    assert len({link.incident_id for link in links}) == 1
