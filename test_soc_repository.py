import pytest
from datetime import datetime, timezone
from sqlmodel import Session, select
from sqlalchemy.exc import IntegrityError
from database import engine, list_rules, get_rule_with_deployments, create_rule, update_rule, toggle_rule_deployment, list_distinct_mitre_tactics, list_distinct_risk_scenarios
from models import Identity, Device, NormalizedEvent, ConnectorState, SecurityEvent, Rule, Finding, Incident, IncidentFinding, RuleDeployment

def test_normalized_event_round_trips_through_identity_and_device_fks(clean_db):
    with Session(engine) as session:
        identity = Identity(external_id="user-001", username="jane.doe", display_name="Jane Doe")
        device = Device(external_id="device-001", hostname="ws-001", device_type="workstation")
        raw_event = SecurityEvent(source="ad", external_event_id="evt-1", occurred_at=datetime.now(timezone.utc), event_type="logon", hostname="ws-001", payload={})
        session.add(identity)
        session.add(device)
        session.add(raw_event)
        session.commit()
        session.refresh(identity)
        session.refresh(device)
        session.refresh(raw_event)

        event = NormalizedEvent(
            raw_event_id=raw_event.id,
            source="ad",
            category="authentication",
            action="logon",
            outcome="success",
            identity_id=identity.id,
            device_id=device.id,
            hostname="ws-001",
            src_ip="10.0.1.1",
            dst_ip=None,
            severity="low",
            attributes={},
            event_time=datetime.now(timezone.utc),
        )
        session.add(event)
        session.commit()
        session.refresh(event)

        fetched = session.get(NormalizedEvent, event.id)
        assert fetched.identity_id == identity.id
        assert fetched.device_id == device.id
        assert fetched.schema_version == 1

def test_connector_state_enforces_unique_source(clean_db):
    with Session(engine) as session:
        session.add(ConnectorState(source="ad", cursor="0"))
        session.commit()

        session.add(ConnectorState(source="ad", cursor="100"))
        with pytest.raises(IntegrityError):
            session.commit()

def test_rule_finding_incident_round_trip(clean_db):
    with Session(engine) as session:
        rule = Rule(rule_id="AUTH-001", title="Multiple failed logons", logsource={"category": "authentication"}, selections={}, condition={"kind": "count_threshold"}, severity="medium")
        session.add(rule)
        session.commit()
        session.refresh(rule)

        finding = Finding(rule_id=rule.rule_id, rule_version=rule.version, severity="medium", evidence_event_ids=[1, 2, 3], explanation="5 failed logons", occurred_at=datetime.now(timezone.utc))
        session.add(finding)
        session.commit()
        session.refresh(finding)

        incident = Incident(title="Possible brute force", first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc))
        session.add(incident)
        session.commit()
        session.refresh(incident)

        link = IncidentFinding(incident_id=incident.id, finding_id=finding.id)
        session.add(link)
        session.commit()
        session.refresh(link)

        assert link.incident_id == incident.id
        assert link.finding_id == finding.id

def test_incident_finding_enforces_unique_pair(clean_db):
    with Session(engine) as session:
        rule = Rule(rule_id="AUTH-001", title="Multiple failed logons", logsource={}, selections={}, condition={}, severity="medium")
        session.add(rule)
        session.commit()
        session.refresh(rule)

        finding = Finding(rule_id=rule.rule_id, rule_version=rule.version, severity="medium", evidence_event_ids=[1], explanation="x", occurred_at=datetime.now(timezone.utc))
        session.add(finding)
        incident = Incident(title="x", first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc))
        session.add(incident)
        session.commit()
        session.refresh(finding)
        session.refresh(incident)

        session.add(IncidentFinding(incident_id=incident.id, finding_id=finding.id))
        session.commit()

        session.add(IncidentFinding(incident_id=incident.id, finding_id=finding.id))
        with pytest.raises(IntegrityError):
            session.commit()

def test_rule_deployment_round_trips_through_rule_fk(clean_db):
    with Session(engine) as session:
        rule = Rule(rule_id="AUTH-001", title="x", logsource={}, selections={}, condition={}, severity="medium")
        session.add(rule)
        session.commit()
        session.refresh(rule)

        deployment = RuleDeployment(rule_id=rule.rule_id, source="ad", technology="windows_security_log")
        session.add(deployment)
        session.commit()
        session.refresh(deployment)

        fetched = session.get(RuleDeployment, deployment.id)
        assert fetched.rule_id == rule.rule_id
        assert fetched.enabled is True

def _rule_dict(rule_id="TEST-001", severity="medium", risk_scenario="test scenario"):
    return {
        "rule_id": rule_id,
        "title": "Test rule",
        "logsource": {"category": "authentication"},
        "selections": {"sel_fail": {"outcome": "failure"}},
        "condition": {"kind": "count_threshold", "selection": "sel_fail", "group_by": "identity_id", "window_minutes": 5, "min_count": 5},
        "severity": severity,
        "mitre_tactics": ["Credential Access"],
        "risk_scenario": risk_scenario,
    }

def test_list_rules_filters_by_severity(clean_db):
    create_rule(_rule_dict("TEST-001", severity="high"))
    create_rule(_rule_dict("TEST-002", severity="low"))

    high_rules = list_rules(severity="high")

    assert [r.rule_id for r in high_rules] == ["TEST-001"]

def test_list_rules_filters_by_source(clean_db):
    create_rule(_rule_dict("TEST-001"))
    create_rule(_rule_dict("TEST-002"))
    with Session(engine) as session:
        rule = session.exec(select(Rule).where(Rule.rule_id == "TEST-001")).first()
        session.add(RuleDeployment(rule_id=rule.rule_id, source="ad", technology="windows_security_log"))
        session.commit()

    ad_rules = list_rules(source="ad")

    assert [r.rule_id for r in ad_rules] == ["TEST-001"]

def test_update_rule_leaves_version_unchanged_on_severity_only_edit(clean_db):
    rule = create_rule(_rule_dict("TEST-001"))
    assert rule.version == 1

    updated = update_rule("TEST-001", {"severity": "low"})

    assert updated.severity == "low"
    assert updated.version == 1

def test_update_rule_bumps_version_on_condition_change(clean_db):
    create_rule(_rule_dict("TEST-001"))

    updated = update_rule("TEST-001", {"condition": {"kind": "count_threshold", "selection": "sel_fail", "group_by": "identity_id", "window_minutes": 10, "min_count": 8}})

    assert updated.version == 2

def test_toggle_rule_deployment_flips_enabled(clean_db):
    create_rule(_rule_dict("TEST-001"))
    with Session(engine) as session:
        deployment = RuleDeployment(rule_id="TEST-001", source="ad", technology="windows_security_log")
        session.add(deployment)
        session.commit()
        session.refresh(deployment)
        deployment_id = deployment.id

    toggle_rule_deployment("TEST-001", deployment_id, enabled=False)

    with Session(engine) as session:
        refetched = session.get(RuleDeployment, deployment_id)
    assert refetched.enabled is False

def test_get_rule_with_deployments_returns_both(clean_db):
    create_rule(_rule_dict("TEST-001"))
    with Session(engine) as session:
        session.add(RuleDeployment(rule_id="TEST-001", source="ad", technology="windows_security_log"))
        session.commit()

    rule, deployments = get_rule_with_deployments("TEST-001")

    assert rule.rule_id == "TEST-001"
    assert len(deployments) == 1

def test_list_distinct_mitre_tactics_and_risk_scenarios(clean_db):
    create_rule(_rule_dict("TEST-001", risk_scenario="Scenario A"))
    create_rule(_rule_dict("TEST-002", risk_scenario="Scenario B"))

    assert list_distinct_mitre_tactics() == ["Credential Access"]
    assert sorted(list_distinct_risk_scenarios()) == ["Scenario A", "Scenario B"]

def _make_finding(rule_id="AUTH-001", occurred_at=None, identity_id=None, src_ip=None, hostname=None):
    occurred_at = occurred_at or datetime.now(timezone.utc)
    with Session(engine) as session:
        finding = Finding(
            rule_id=rule_id, rule_version=1, severity="medium", identity_id=identity_id,
            src_ip=src_ip, hostname=hostname, evidence_event_ids=[1], explanation="x", occurred_at=occurred_at,
        )
        session.add(finding)
        session.commit()
        session.refresh(finding)
        return finding

def test_list_incidents_filters_by_status(clean_db):
    from database import list_incidents, update_incident_status
    with Session(engine) as session:
        open_incident = Incident(title="open one", first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc))
        resolved_incident = Incident(title="resolved one", first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc), status="resolved")
        session.add(open_incident)
        session.add(resolved_incident)
        session.commit()

    open_incidents = list_incidents(status="open")

    assert [i.title for i in open_incidents] == ["open one"]

def test_get_incident_detail_orders_findings_and_handles_null_scope(clean_db):
    from database import get_incident_detail

    with Session(engine) as session:
        rule = Rule(rule_id="AUTH-001", title="x", logsource={}, selections={}, condition={}, severity="medium")
        session.add(rule)
        session.commit()

    earlier = _make_finding(occurred_at=datetime(2026, 1, 1, tzinfo=timezone.utc), identity_id=None, src_ip=None, hostname=None)
    later = _make_finding(occurred_at=datetime(2026, 1, 2, tzinfo=timezone.utc))

    with Session(engine) as session:
        incident = Incident(title="x", first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc))
        session.add(incident)
        session.commit()
        session.refresh(incident)
        session.add(IncidentFinding(incident_id=incident.id, finding_id=earlier.id))
        session.add(IncidentFinding(incident_id=incident.id, finding_id=later.id))
        session.commit()
        incident_id = incident.id

    detail = get_incident_detail(incident_id)

    assert [f.id for f in detail["findings"]] == [earlier.id, later.id]
    assert detail["findings"][0].identity_id is None
    assert detail["findings"][0].src_ip is None

def test_update_incident_status_rejects_invalid_value(clean_db):
    from database import update_incident_status
    with Session(engine) as session:
        incident = Incident(title="x", first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc))
        session.add(incident)
        session.commit()
        session.refresh(incident)
        incident_id = incident.id

    with pytest.raises(ValueError):
        update_incident_status(incident_id, "not-a-real-status")

def test_list_unlinked_findings_excludes_linked(clean_db):
    from database import list_unlinked_findings

    with Session(engine) as session:
        session.add(Rule(rule_id="AUTH-001", title="x", logsource={}, selections={}, condition={}, severity="medium"))
        session.commit()

    linked = _make_finding()
    unlinked = _make_finding()
    with Session(engine) as session:
        incident = Incident(title="x", first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc))
        session.add(incident)
        session.commit()
        session.refresh(incident)
        session.add(IncidentFinding(incident_id=incident.id, finding_id=linked.id))
        session.commit()

    results = list_unlinked_findings()

    assert [f.id for f in results] == [unlinked.id]

def test_list_rules_does_not_duplicate_rule_with_multiple_deployments_on_same_source(clean_db):
    create_rule(_rule_dict("TEST-001"))
    with Session(engine) as session:
        session.add(RuleDeployment(rule_id="TEST-001", source="ad", technology="windows_security_log"))
        session.add(RuleDeployment(rule_id="TEST-001", source="ad", technology="windows_defender"))
        session.commit()

    results = list_rules(source="ad")

    assert len(results) == 1

def test_list_rules_orders_by_rule_id(clean_db):
    create_rule(_rule_dict("TEST-002"))
    create_rule(_rule_dict("TEST-001"))

    results = list_rules()

    assert [r.rule_id for r in results] == ["TEST-001", "TEST-002"]

def test_toggle_rule_deployment_raises_on_missing_deployment(clean_db):
    with pytest.raises(ValueError):
        toggle_rule_deployment("TEST-001", 999999, enabled=False)

def test_update_rule_raises_on_missing_rule(clean_db):
    with pytest.raises(ValueError):
        update_rule("NO-SUCH-RULE", {"severity": "low"})

def test_update_incident_status_raises_on_missing_incident(clean_db):
    from database import update_incident_status
    with pytest.raises(ValueError):
        update_incident_status(999999, "resolved")

def test_update_incident_assignee_raises_on_missing_incident(clean_db):
    from database import update_incident_assignee
    with pytest.raises(ValueError):
        update_incident_assignee(999999, 1)

def test_update_incident_assignee_accepts_none_to_unassign(clean_db):
    from database import update_incident_assignee
    from models import User
    # clean_db truncates users, so the assignee has to exist in this test
    with Session(engine) as session:
        user = User(username="assignee", email="assignee@example.com", hashed_password="x")
        session.add(user)
        session.commit()
        session.refresh(user)
        incident = Incident(title="x", first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc), assigned_user_id=user.id)
        session.add(incident)
        session.commit()
        session.refresh(incident)
        incident_id = incident.id

    updated = update_incident_assignee(incident_id, None)

    assert updated.assigned_user_id is None

def test_update_incident_assignee_raises_value_error_on_unknown_user(clean_db):
    from database import update_incident_assignee
    with Session(engine) as session:
        incident = Incident(title="x", first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc))
        session.add(incident)
        session.commit()
        session.refresh(incident)
        incident_id = incident.id

    with pytest.raises(ValueError):
        update_incident_assignee(incident_id, 999999)

def test_list_incidents_orders_by_last_seen_descending(clean_db):
    from database import list_incidents
    with Session(engine) as session:
        older = Incident(title="older", first_seen=datetime(2026, 1, 1, tzinfo=timezone.utc), last_seen=datetime(2026, 1, 1, tzinfo=timezone.utc))
        newer = Incident(title="newer", first_seen=datetime(2026, 1, 2, tzinfo=timezone.utc), last_seen=datetime(2026, 1, 2, tzinfo=timezone.utc))
        session.add(older)
        session.add(newer)
        session.commit()

    results = list_incidents()

    assert [i.title for i in results] == ["newer", "older"]

def test_list_unlinked_findings_orders_by_occurred_at_descending(clean_db):
    from database import list_unlinked_findings
    with Session(engine) as session:
        session.add(Rule(rule_id="AUTH-001", title="x", logsource={}, selections={}, condition={}, severity="medium"))
        session.commit()

    older = _make_finding(occurred_at=datetime(2026, 1, 1, tzinfo=timezone.utc))
    newer = _make_finding(occurred_at=datetime(2026, 1, 2, tzinfo=timezone.utc))

    results = list_unlinked_findings()

    assert [f.id for f in results] == [newer.id, older.id]

def _make_normalized_event(identity_id=None, outcome="failure", severity="medium", event_time=None):
    event_time = event_time or datetime.now(timezone.utc)
    with Session(engine) as session:
        raw = SecurityEvent(source="ad", external_event_id=f"evt-{datetime.now(timezone.utc).timestamp()}-{outcome}-{severity}", occurred_at=event_time, event_type="logon", hostname="ws-001", payload={})
        session.add(raw)
        session.commit()
        session.refresh(raw)

        normalized = NormalizedEvent(
            raw_event_id=raw.id, source="ad", category="authentication", action="logon", outcome=outcome,
            identity_id=identity_id, severity=severity, attributes={}, event_time=event_time,
        )
        session.add(normalized)
        session.commit()
        session.refresh(normalized)
        return normalized

def test_list_normalized_events_overrides_severity_to_high_when_linked_to_finding(clean_db):
    from database import list_normalized_events
    with Session(engine) as session:
        session.add(Rule(rule_id="AUTH-001", title="x", logsource={}, selections={}, condition={}, severity="medium"))
        session.commit()

    linked_event = _make_normalized_event(severity="medium")
    with Session(engine) as session:
        finding = Finding(rule_id="AUTH-001", rule_version=1, severity="medium", evidence_event_ids=[linked_event.id], explanation="x", occurred_at=datetime.now(timezone.utc))
        session.add(finding)
        session.commit()

    results = list_normalized_events()

    matching = next(r for r in results if r["id"] == linked_event.id)
    assert matching["severity"] == "high"
    assert matching["finding_id"] is not None

def test_list_normalized_events_does_not_promote_unlinked_failure_to_high(clean_db):
    from database import list_normalized_events

    unlinked_event = _make_normalized_event(outcome="failure", severity="medium")

    results = list_normalized_events()

    matching = next(r for r in results if r["id"] == unlinked_event.id)
    assert matching["severity"] == "medium"
    assert matching["finding_id"] is None

def test_list_normalized_events_filters_by_high_severity(clean_db):
    from database import list_normalized_events
    with Session(engine) as session:
        session.add(Rule(rule_id="AUTH-001", title="x", logsource={}, selections={}, condition={}, severity="medium"))
        session.commit()

    linked_event = _make_normalized_event(severity="medium")
    _make_normalized_event(severity="medium")
    with Session(engine) as session:
        finding = Finding(rule_id="AUTH-001", rule_version=1, severity="medium", evidence_event_ids=[linked_event.id], explanation="x", occurred_at=datetime.now(timezone.utc))
        session.add(finding)
        session.commit()

    results = list_normalized_events(severity="high")

    assert [r["id"] for r in results] == [linked_event.id]

def test_list_normalized_events_includes_event_with_null_identity(clean_db):
    from database import list_normalized_events
    _make_normalized_event(identity_id=None)

    results = list_normalized_events()

    assert len(results) == 1
    assert results[0]["identity_id"] is None

def test_list_normalized_events_defaults_null_severity_to_low(clean_db):
    from database import list_normalized_events
    event = _make_normalized_event(severity=None)

    results = list_normalized_events()

    matching = next(r for r in results if r["id"] == event.id)
    assert matching["severity"] == "low"

def test_list_normalized_events_applies_limit_offset_after_severity_filter(clean_db):
    from database import list_normalized_events
    for i in range(5):
        _make_normalized_event(severity="medium", event_time=datetime(2026, 1, 1, i, tzinfo=timezone.utc))

    first_page = list_normalized_events(limit=2, offset=0)
    second_page = list_normalized_events(limit=2, offset=2)

    assert len(first_page) == 2
    assert len(second_page) == 2
    assert {r["id"] for r in first_page} != {r["id"] for r in second_page}

def test_list_normalized_events_limit_applies_after_severity_filter_not_before(clean_db):
    from database import list_normalized_events
    with Session(engine) as session:
        session.add(Rule(rule_id="AUTH-001", title="x", logsource={}, selections={}, condition={}, severity="medium"))
        session.commit()

    _make_normalized_event(severity="medium", event_time=datetime(2026, 1, 1, 0, tzinfo=timezone.utc))
    linked_event = _make_normalized_event(severity="medium", event_time=datetime(2026, 1, 1, 1, tzinfo=timezone.utc))
    with Session(engine) as session:
        session.add(Finding(rule_id="AUTH-001", rule_version=1, severity="medium", evidence_event_ids=[linked_event.id], explanation="x", occurred_at=datetime.now(timezone.utc)))
        session.commit()

    results = list_normalized_events(severity="high", limit=1, offset=0)

    assert [r["id"] for r in results] == [linked_event.id]
