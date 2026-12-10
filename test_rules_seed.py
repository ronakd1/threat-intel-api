from sqlmodel import Session, select
from sqlalchemy import func
from database import engine
from models import Rule, RuleDeployment
from rules_seed import AD_IDENTITY_RULES, DEFENDER_PROCESS_RULES, MERAKI_NETWORK_RULES, MERAKI_SYSLOG_RULES, CROSS_SOURCE_RULES, seed_rules

VALID_KINDS = {"match", "count_threshold", "sequence", "duration"}

def test_rule_batch_has_unique_ids_and_valid_condition_kinds():
    rule_ids = [rule["rule_id"] for rule in AD_IDENTITY_RULES]
    assert len(rule_ids) == len(set(rule_ids))
    assert len(AD_IDENTITY_RULES) == 32
    for expected_id in ("SESSION-001", "PRIV-001", "CRED-001"):
        assert expected_id in rule_ids

    for rule in AD_IDENTITY_RULES:
        assert rule["condition"]["kind"] in VALID_KINDS

def test_rule_batch_has_mitre_tactics_and_risk_scenario_tags():
    for rule in AD_IDENTITY_RULES:
        assert rule["mitre_tactics"]
        assert rule["risk_scenario"]

def test_seed_rules_persists_mitre_tactics_and_risk_scenario(clean_db):
    seed_rules()

    with Session(engine) as session:
        rule = session.exec(select(Rule).where(Rule.rule_id == "AUTH-001")).first()

    assert rule.mitre_tactics == AD_IDENTITY_RULES[0]["mitre_tactics"]
    assert rule.risk_scenario == AD_IDENTITY_RULES[0]["risk_scenario"]

def test_seed_rules_persists_all_and_is_idempotent(clean_db):
    count = seed_rules()
    assert count == len(AD_IDENTITY_RULES) + len(DEFENDER_PROCESS_RULES) + len(MERAKI_NETWORK_RULES) + len(MERAKI_SYSLOG_RULES) + len(CROSS_SOURCE_RULES)

    with Session(engine) as session:
        persisted = session.exec(select(func.count()).select_from(Rule)).one()
    assert persisted == len(AD_IDENTITY_RULES) + len(DEFENDER_PROCESS_RULES) + len(MERAKI_NETWORK_RULES) + len(MERAKI_SYSLOG_RULES) + len(CROSS_SOURCE_RULES)

    seed_rules()
    with Session(engine) as session:
        persisted_again = session.exec(select(func.count()).select_from(Rule)).one()
    assert persisted_again == len(AD_IDENTITY_RULES) + len(DEFENDER_PROCESS_RULES) + len(MERAKI_NETWORK_RULES) + len(MERAKI_SYSLOG_RULES) + len(CROSS_SOURCE_RULES)

def test_seed_rules_backfills_one_deployment_per_rule(clean_db):
    seed_rules()

    ad_ids = {rule["rule_id"] for rule in AD_IDENTITY_RULES}
    defender_ids = {rule["rule_id"] for rule in DEFENDER_PROCESS_RULES}
    meraki_ids = {rule["rule_id"] for rule in MERAKI_NETWORK_RULES + MERAKI_SYSLOG_RULES}
    cross_source_ids = {rule["rule_id"] for rule in CROSS_SOURCE_RULES}

    with Session(engine) as session:
        for rule in session.exec(select(Rule)).all():
            statement = select(RuleDeployment).where(RuleDeployment.rule_id == rule.rule_id)
            deployments = session.exec(statement).all()
            assert len(deployments) == 1
            if rule.rule_id in ad_ids:
                assert deployments[0].source == "ad"
                assert deployments[0].technology == "windows_security_log"
            elif rule.rule_id in defender_ids:
                assert deployments[0].source == "defender"
                assert deployments[0].technology == "microsoft_defender_for_endpoint"
            elif rule.rule_id in meraki_ids:
                assert deployments[0].source == "meraki"
                assert deployments[0].technology == "cisco_meraki_mx"
            else:
                assert rule.rule_id in cross_source_ids
                assert deployments[0].source == "cross_source"
                assert deployments[0].technology == "multi_vendor"

    seed_rules()
    with Session(engine) as session:
        count = session.exec(select(func.count()).select_from(RuleDeployment)).one()
    assert count == len(AD_IDENTITY_RULES) + len(DEFENDER_PROCESS_RULES) + len(MERAKI_NETWORK_RULES) + len(MERAKI_SYSLOG_RULES) + len(CROSS_SOURCE_RULES)

def test_cross_source_rule_batch_has_valid_shape():
    by_id = {rule["rule_id"]: rule for rule in CROSS_SOURCE_RULES}
    assert set(by_id) == {"XSRC-001", "XSRC-002", "XSRC-003", "XSRC-004", "XSRC-005", "XSRC-006", "XSRC-008", "XSRC-009"}
    assert all(rule["condition"]["kind"] == "sequence" for rule in CROSS_SOURCE_RULES)
    assert [by_id[r]["condition"]["after_rule_id"] for r in ("XSRC-001", "XSRC-002", "XSRC-003", "XSRC-004", "XSRC-005")] == ["AUTH-001", "DEFEND-005", "MERAKI-009", "AUTH-002", "XSRC-004"]
    assert by_id["XSRC-002"]["condition"]["group_by"] == by_id["XSRC-003"]["condition"]["group_by"] == "hostname"
    assert by_id["XSRC-003"]["logsource"]["category"] == "process_execution"

def test_seed_rules_total_is_100(clean_db):
    assert seed_rules() == 100

def test_meraki_syslog_rule_batch_has_valid_shape():
    rule_ids = [rule["rule_id"] for rule in MERAKI_SYSLOG_RULES]
    assert rule_ids == [f"MERAKI-0{n}" for n in [*range(16, 26), *range(27, 31)]]
    for rule in MERAKI_SYSLOG_RULES:
        assert rule["condition"]["kind"] in VALID_KINDS
        assert rule["logsource"]["category"] in ("network_connection", "web_request")
        assert rule["mitre_tactics"] and rule["risk_scenario"]
        if rule["condition"]["kind"] != "match":
            assert rule["condition"]["group_by"] == "src_ip"

def test_seed_rules_deploys_meraki_syslog_rules_with_meraki_technology(clean_db):
    seed_rules()
    with Session(engine) as session:
        deployment = session.exec(select(RuleDeployment).where(RuleDeployment.rule_id == "MERAKI-022")).first()
    assert (deployment.source, deployment.technology) == ("meraki", "cisco_meraki_mx")

def test_seed_rules_deploys_cross_source_rule(clean_db):
    seed_rules()
    with Session(engine) as session:
        deployment = session.exec(select(RuleDeployment).where(RuleDeployment.rule_id == "XSRC-001")).first()
    assert deployment.source == "cross_source"

def test_defender_rule_batch_has_unique_ids_and_valid_condition_kinds():
    rule_ids = [rule["rule_id"] for rule in DEFENDER_PROCESS_RULES]
    assert len(rule_ids) == len(set(rule_ids)) == 28
    for rule in DEFENDER_PROCESS_RULES:
        assert rule["condition"]["kind"] in VALID_KINDS
        assert rule["logsource"]["category"] in ("process_execution", "registry", "file_activity", "endpoint_network")

def test_defender_rule_batch_has_mitre_tactics_and_risk_scenario_tags():
    for rule in DEFENDER_PROCESS_RULES:
        assert rule["mitre_tactics"]
        assert rule["risk_scenario"]

def test_seed_rules_deploys_defender_rules_with_defender_technology(clean_db):
    seed_rules()
    with Session(engine) as session:
        deployment = session.exec(select(RuleDeployment).where(RuleDeployment.rule_id == "DEFEND-001")).first()
    assert deployment.source == "defender"
    assert deployment.technology == "microsoft_defender_for_endpoint"

def test_meraki_rule_batch_has_unique_ids_and_valid_condition_kinds():
    rule_ids = [rule["rule_id"] for rule in MERAKI_NETWORK_RULES]
    assert len(rule_ids) == len(set(rule_ids)) == 18
    for rule in MERAKI_NETWORK_RULES:
        assert rule["condition"]["kind"] in VALID_KINDS
        # MERAKI-032 follows an AMP verdict into the URL log
        assert rule["logsource"]["category"] in ("network_security", "web_request")

def test_meraki_rule_batch_has_mitre_tactics_and_risk_scenario_tags():
    for rule in MERAKI_NETWORK_RULES:
        assert rule["mitre_tactics"]
        assert rule["risk_scenario"]

def test_seed_rules_deploys_meraki_rules_with_meraki_technology(clean_db):
    seed_rules()
    with Session(engine) as session:
        deployment = session.exec(select(RuleDeployment).where(RuleDeployment.rule_id == "MERAKI-001")).first()
    assert deployment.source == "meraki"
    assert deployment.technology == "cisco_meraki_mx"

def test_seed_disables_retired_rule_ids_left_in_an_existing_db(clean_db):
    from database import upsert_rule
    upsert_rule({"rule_id": "XSRC-007", "title": "old", "logsource": {"category": "audit"}, "selections": {"s": {"action": "log_cleared"}},
                 "condition": {"kind": "match", "selection": "s"}, "severity": "critical", "mitre_tactics": [], "risk_scenario": "old"})
    seed_rules()
    with Session(engine) as session:
        assert session.exec(select(Rule).where(Rule.rule_id == "XSRC-007")).one().enabled is False
