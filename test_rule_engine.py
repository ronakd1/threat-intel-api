from datetime import datetime, timedelta, timezone
from sqlmodel import Session, select
from sqlalchemy import func
from database import engine, upsert_identity
from models import SecurityEvent, NormalizedEvent, Rule, Finding, Incident, IncidentFinding
from rule_engine import evaluate_rules_for_event

BASE_TIME = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

def _make_event(identity_id: int, outcome: str, event_time: datetime, category: str = "authentication", src_ip: str = "10.0.1.1", hostname: str = "ws-001"):
    with Session(engine) as session:
        raw = SecurityEvent(
            source="ad",
            external_event_id=f"evt-{identity_id}-{outcome}-{event_time.isoformat()}-{src_ip}",
            occurred_at=event_time,
            event_type="logon",
            hostname=hostname,
            payload={},
        )
        session.add(raw)
        session.commit()
        session.refresh(raw)

        normalized = NormalizedEvent(
            raw_event_id=raw.id,
            source="ad",
            category=category,
            action="logon",
            outcome=outcome,
            identity_id=identity_id,
            src_ip=src_ip,
            hostname=hostname,
            event_time=event_time,
            attributes={},
        )
        session.add(normalized)
        session.commit()
        session.refresh(normalized)
        return normalized

def _make_count_threshold_rule(rule_id="AUTH-001", min_count=5, window_minutes=5, enabled=True):
    with Session(engine) as session:
        rule = Rule(
            rule_id=rule_id,
            title="Multiple failed logons",
            logsource={"category": "authentication"},
            selections={"sel_fail": {"outcome": "failure"}},
            condition={"kind": "count_threshold", "selection": "sel_fail", "group_by": "identity_id", "window_minutes": window_minutes, "min_count": min_count},
            severity="medium",
            enabled=enabled,
        )
        session.add(rule)
        session.commit()
        session.refresh(rule)
        return rule

def _make_sequence_rule(rule_id="AUTH-002", after_rule_id="AUTH-001", window_minutes=5, enabled=True):
    with Session(engine) as session:
        rule = Rule(
            rule_id=rule_id,
            title="Successful logon after failed-logon burst",
            logsource={"category": "authentication"},
            selections={"sel_success": {"outcome": "success"}},
            condition={"kind": "sequence", "selection": "sel_success", "after_rule_id": after_rule_id, "group_by": "identity_id", "window_minutes": window_minutes},
            severity="high",
            enabled=enabled,
        )
        session.add(rule)
        session.commit()
        session.refresh(rule)
        return rule

def _make_match_rule(rule_id="MATCH-001", enabled=True):
    with Session(engine) as session:
        rule = Rule(
            rule_id=rule_id,
            title="Single event match",
            logsource={"category": "authentication"},
            selections={"sel_success": {"outcome": "success"}},
            condition={"kind": "match", "selection": "sel_success"},
            severity="low",
            enabled=enabled,
        )
        session.add(rule)
        session.commit()
        session.refresh(rule)
        return rule

def test_match_rule_fires_once_per_matching_event(clean_db):
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    _make_match_rule()

    findings = evaluate_rules_for_event(_make_event(identity.id, "success", BASE_TIME))

    assert len(findings) == 1
    assert findings[0].rule_id == "MATCH-001"
    assert findings[0].evidence_event_ids == [findings[0].evidence_event_ids[0]]

def test_match_rule_does_not_fire_on_non_matching_event(clean_db):
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    _make_match_rule()

    findings = evaluate_rules_for_event(_make_event(identity.id, "failure", BASE_TIME))

    assert findings == []

def _make_src_ip_count_threshold_rule(rule_id="SRC-001", min_count=5, window_minutes=5):
    with Session(engine) as session:
        rule = Rule(
            rule_id=rule_id,
            title="Multiple failed logons from one source",
            logsource={"category": "authentication"},
            selections={"sel_fail": {"outcome": "failure"}},
            condition={"kind": "count_threshold", "selection": "sel_fail", "group_by": "src_ip", "window_minutes": window_minutes, "min_count": min_count},
            severity="medium",
        )
        session.add(rule)
        session.commit()
        session.refresh(rule)
        return rule

def _make_src_ip_sequence_rule(rule_id="SRC-002", after_rule_id="SRC-001", window_minutes=5):
    with Session(engine) as session:
        rule = Rule(
            rule_id=rule_id,
            title="Successful logon after source-based failure burst",
            logsource={"category": "authentication"},
            selections={"sel_success": {"outcome": "success"}},
            condition={"kind": "sequence", "selection": "sel_success", "after_rule_id": after_rule_id, "group_by": "src_ip", "window_minutes": window_minutes},
            severity="high",
        )
        session.add(rule)
        session.commit()
        session.refresh(rule)
        return rule

def test_sequence_grouped_by_src_ip_creates_finding_and_incident(clean_db):
    identity_a = upsert_identity("user-001", "jane.doe", "Jane Doe")
    identity_b = upsert_identity("user-002", "john.smith", "John Smith")
    _make_src_ip_count_threshold_rule(min_count=5)
    _make_src_ip_sequence_rule()

    attacker_ip = "203.0.113.50"
    burst_findings = []
    for i in range(5):
        burst_findings = evaluate_rules_for_event(_make_event(identity_a.id, "failure", BASE_TIME + timedelta(seconds=10 * i), src_ip=attacker_ip))
    count_threshold_finding = burst_findings[0]
    assert count_threshold_finding.src_ip == attacker_ip

    success_event = _make_event(identity_b.id, "success", BASE_TIME + timedelta(seconds=60), src_ip=attacker_ip)
    sequence_findings = evaluate_rules_for_event(success_event)

    assert len(sequence_findings) == 1
    sequence_finding = sequence_findings[0]
    assert sequence_finding.rule_id == "SRC-002"
    assert sequence_finding.src_ip == attacker_ip

    with Session(engine) as session:
        links = session.exec(select(IncidentFinding)).all()
    linked_finding_ids = {link.finding_id for link in links}
    assert count_threshold_finding.id in linked_finding_ids
    assert sequence_finding.id in linked_finding_ids

def test_count_threshold_does_not_conflate_events_with_unresolved_identity(clean_db):
    _make_count_threshold_rule(min_count=5)

    findings = []
    for i in range(5):
        findings = evaluate_rules_for_event(_make_event(None, "failure", BASE_TIME + timedelta(seconds=10 * i)))

    assert findings == []

def test_count_threshold_does_not_count_events_from_a_different_category(clean_db):
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    _make_count_threshold_rule(min_count=5)

    for i in range(4):
        evaluate_rules_for_event(_make_event(identity.id, "failure", BASE_TIME + timedelta(seconds=10 * i), category="network"))

    findings = evaluate_rules_for_event(_make_event(identity.id, "failure", BASE_TIME + timedelta(seconds=50)))

    assert findings == []

def test_count_threshold_does_not_refire_on_every_event_past_threshold(clean_db):
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    _make_count_threshold_rule(min_count=5)

    all_findings = []
    for i in range(8):
        all_findings += evaluate_rules_for_event(_make_event(identity.id, "failure", BASE_TIME + timedelta(seconds=10 * i)))

    assert len(all_findings) == 1

def test_malformed_rule_is_skipped_without_crashing_evaluation(clean_db):
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    with Session(engine) as session:
        session.add(Rule(
            rule_id="BROKEN-001",
            title="Broken rule with a typo'd selection name",
            logsource={"category": "authentication"},
            selections={"sel_fail": {"outcome": "failure"}},
            condition={"kind": "count_threshold", "selection": "typo_name", "group_by": "identity_id", "window_minutes": 5, "min_count": 1},
            severity="medium",
        ))
        session.commit()
    _make_match_rule(rule_id="OK-001")

    findings = evaluate_rules_for_event(_make_event(identity.id, "success", BASE_TIME))

    assert len(findings) == 1
    assert findings[0].rule_id == "OK-001"

def test_count_threshold_does_not_fire_below_min_count(clean_db):
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    _make_count_threshold_rule(min_count=5)

    findings = []
    for i in range(2):
        findings = evaluate_rules_for_event(_make_event(identity.id, "failure", BASE_TIME + timedelta(seconds=10 * i)))

    assert findings == []

def test_count_threshold_fires_at_min_count_scoped_to_identity(clean_db):
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    _make_count_threshold_rule(min_count=5)

    events = [_make_event(identity.id, "failure", BASE_TIME + timedelta(seconds=10 * i)) for i in range(5)]
    findings = []
    for event in events:
        findings = evaluate_rules_for_event(event)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "AUTH-001"
    assert finding.identity_id == identity.id
    assert set(finding.evidence_event_ids) == {e.id for e in events}

def test_count_threshold_finding_without_followup_creates_no_incident(clean_db):
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    _make_count_threshold_rule(min_count=5)
    _make_sequence_rule()

    findings = []
    for i in range(5):
        findings = evaluate_rules_for_event(_make_event(identity.id, "failure", BASE_TIME + timedelta(seconds=10 * i)))

    with Session(engine) as session:
        incident_count = session.exec(select(func.count()).select_from(Incident)).one()
    assert incident_count == 0
    assert len(findings) == 1
    assert findings[0].rule_id == "AUTH-001"

def test_sequence_after_count_threshold_creates_finding_and_incident(clean_db):
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    _make_count_threshold_rule(min_count=5)
    _make_sequence_rule()

    burst_findings = []
    for i in range(5):
        burst_findings = evaluate_rules_for_event(_make_event(identity.id, "failure", BASE_TIME + timedelta(seconds=10 * i)))
    count_threshold_finding = burst_findings[0]

    success_event = _make_event(identity.id, "success", BASE_TIME + timedelta(seconds=60))
    sequence_findings = evaluate_rules_for_event(success_event)

    assert len(sequence_findings) == 1
    sequence_finding = sequence_findings[0]
    assert sequence_finding.rule_id == "AUTH-002"

    with Session(engine) as session:
        links = session.exec(select(IncidentFinding)).all()

    linked_finding_ids = {link.finding_id for link in links}
    assert count_threshold_finding.id in linked_finding_ids
    assert sequence_finding.id in linked_finding_ids
    assert len({link.incident_id for link in links}) == 1

def test_disabled_rule_never_fires(clean_db):
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    _make_count_threshold_rule(min_count=5, enabled=False)

    findings = []
    for i in range(5):
        findings = evaluate_rules_for_event(_make_event(identity.id, "failure", BASE_TIME + timedelta(seconds=10 * i)))

    assert findings == []

def test_two_identities_independently_crossing_threshold_produce_separate_findings(clean_db):
    identity_a = upsert_identity("user-001", "jane.doe", "Jane Doe")
    identity_b = upsert_identity("user-002", "john.smith", "John Smith")
    _make_count_threshold_rule(min_count=5)

    for i in range(5):
        evaluate_rules_for_event(_make_event(identity_a.id, "failure", BASE_TIME + timedelta(seconds=10 * i)))
    for i in range(5):
        evaluate_rules_for_event(_make_event(identity_b.id, "failure", BASE_TIME + timedelta(seconds=10 * i)))

    with Session(engine) as session:
        all_findings = session.exec(select(Finding)).all()

    assert len(all_findings) == 2
    identities_seen = {f.identity_id for f in all_findings}
    assert identities_seen == {identity_a.id, identity_b.id}
    for finding in all_findings:
        with Session(engine) as session:
            evidence_identities = {session.get(NormalizedEvent, eid).identity_id for eid in finding.evidence_event_ids}
        assert evidence_identities == {finding.identity_id}

def _make_session_event(identity_id, action: str, event_time: datetime, logon_id: str | None = "0xabc", category: str = "authentication"):
    with Session(engine) as session:
        raw = SecurityEvent(
            source="ad",
            external_event_id=f"evt-{identity_id}-{action}-{event_time.isoformat()}-{logon_id}",
            occurred_at=event_time,
            event_type="logon",
            hostname="ws-001",
            payload={},
        )
        session.add(raw)
        session.commit()
        session.refresh(raw)

        normalized = NormalizedEvent(
            raw_event_id=raw.id,
            source="ad",
            category=category,
            action=action,
            outcome="success",
            identity_id=identity_id,
            event_time=event_time,
            attributes={"logon_id": logon_id} if logon_id is not None else {},
        )
        session.add(normalized)
        session.commit()
        session.refresh(normalized)
        return normalized

def _make_duration_rule(rule_id="SESSION-001", max_duration_minutes=480, enabled=True):
    with Session(engine) as session:
        rule = Rule(
            rule_id=rule_id,
            title="Session exceeded maximum duration",
            logsource={"category": "authentication"},
            selections={
                "sel_logon": {"action": "logon", "outcome": "success"},
                "sel_logoff": {"action": "logoff"},
            },
            condition={
                "kind": "duration",
                "start_selection": "sel_logon",
                "end_selection": "sel_logoff",
                "correlation_field": "logon_id",
                "group_by": "identity_id",
                "max_duration_minutes": max_duration_minutes,
            },
            severity="medium",
            enabled=enabled,
        )
        session.add(rule)
        session.commit()
        session.refresh(rule)
        return rule

def test_duration_rule_fires_when_session_exceeds_threshold(clean_db):
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    _make_duration_rule(max_duration_minutes=480)

    logon = _make_session_event(identity.id, "logon", BASE_TIME, logon_id="0xabc")
    logoff_event = _make_session_event(identity.id, "logoff", BASE_TIME + timedelta(minutes=500), logon_id="0xabc")

    findings = evaluate_rules_for_event(logoff_event)

    assert len(findings) == 1
    assert findings[0].rule_id == "SESSION-001"
    assert findings[0].evidence_event_ids == [logon.id, logoff_event.id]

def test_duration_rule_does_not_fire_under_threshold(clean_db):
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    _make_duration_rule(max_duration_minutes=480)

    _make_session_event(identity.id, "logon", BASE_TIME, logon_id="0xabc")
    logoff_event = _make_session_event(identity.id, "logoff", BASE_TIME + timedelta(minutes=100), logon_id="0xabc")

    findings = evaluate_rules_for_event(logoff_event)

    assert findings == []

def test_duration_rule_does_not_fire_exactly_at_threshold(clean_db):
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    _make_duration_rule(max_duration_minutes=480)

    _make_session_event(identity.id, "logon", BASE_TIME, logon_id="0xabc")
    logoff_event = _make_session_event(identity.id, "logoff", BASE_TIME + timedelta(minutes=480), logon_id="0xabc")

    findings = evaluate_rules_for_event(logoff_event)

    assert findings == []

def test_duration_rule_with_no_matching_logon_produces_no_finding(clean_db):
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    _make_duration_rule(max_duration_minutes=480)

    logoff_event = _make_session_event(identity.id, "logoff", BASE_TIME, logon_id="0xdeadbeef")

    findings = evaluate_rules_for_event(logoff_event)

    assert findings == []

def test_duration_rule_does_not_crash_on_unresolved_identity(clean_db):
    _make_duration_rule(max_duration_minutes=480)

    logoff_event = _make_session_event(None, "logoff", BASE_TIME, logon_id="0xabc")

    findings = evaluate_rules_for_event(logoff_event)

    assert findings == []

def test_get_correlated_event_scopes_lookup_to_correlation_field_and_selection(clean_db):
    from database import get_correlated_event

    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    _make_session_event(identity.id, "logon", BASE_TIME, logon_id="0xaaa")
    matching_logon = _make_session_event(identity.id, "logon", BASE_TIME + timedelta(minutes=5), logon_id="0xbbb")
    _make_session_event(identity.id, "logon", BASE_TIME + timedelta(minutes=10), logon_id="0xccc")

    result = get_correlated_event({"action": "logon", "outcome": "success"}, "logon_id", "0xbbb", BASE_TIME + timedelta(minutes=600))

    assert result.id == matching_logon.id

def test_duration_rule_disabled_never_fires(clean_db):
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    _make_duration_rule(max_duration_minutes=480, enabled=False)

    _make_session_event(identity.id, "logon", BASE_TIME, logon_id="0xabc")
    logoff_event = _make_session_event(identity.id, "logoff", BASE_TIME + timedelta(minutes=500), logon_id="0xabc")

    findings = evaluate_rules_for_event(logoff_event)

    assert findings == []

def test_toggling_rule_deployment_does_not_affect_detection(clean_db):
    from database import create_rule, toggle_rule_deployment
    from models import RuleDeployment

    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    create_rule({
        "rule_id": "AUTH-001",
        "title": "Multiple failed logon attempts for a single account",
        "logsource": {"category": "authentication"},
        "selections": {"sel_fail": {"outcome": "failure"}},
        "condition": {"kind": "count_threshold", "selection": "sel_fail", "group_by": "identity_id", "window_minutes": 5, "min_count": 5},
        "severity": "medium",
        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "test",
    })
    with Session(engine) as session:
        deployment = RuleDeployment(rule_id="AUTH-001", source="ad", technology="windows_security_log")
        session.add(deployment)
        session.commit()
        session.refresh(deployment)
        deployment_id = deployment.id

    toggle_rule_deployment("AUTH-001", deployment_id, enabled=False)

    findings = []
    for i in range(5):
        findings = evaluate_rules_for_event(_make_event(identity.id, "failure", BASE_TIME + timedelta(seconds=10 * i)))

    assert len(findings) == 1
    assert findings[0].rule_id == "AUTH-001"
