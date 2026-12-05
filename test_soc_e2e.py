import copy
from datetime import datetime, timedelta, timezone
from sqlmodel import Session, select
from database import engine, upsert_identity, upsert_device, upsert_dhcp_lease, get_identity_by_external_id
from models import Finding, Incident, IncidentFinding
from simulator.inventory import generate_inventory
from simulator.ad_events import generate_benign_ad_events, inject_failed_login_burst_scenario
from simulator.defender_events import generate_benign_defender_events, inject_lolbin_then_persistence_scenario, inject_shadow_copy_then_admin_scenario
from simulator.meraki_events import generate_benign_meraki_events, inject_ids_alert_burst_scenario, inject_malicious_file_then_alert_scenario
from connectors import ingest_ad_events, ingest_defender_events, ingest_meraki_events
from rule_engine import evaluate_rules_for_event
from rules_seed import seed_rules

SEED = 42
START_TIME = datetime(2026, 1, 1, tzinfo=timezone.utc)

def test_rule_engine_against_realistic_ad_replay(clean_db):
    identities, devices, _ = generate_inventory(SEED)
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

def _build_burst_event(template: dict, identity: dict, device: dict, time, file_name: str, folder_path: str, command_line: str, report_id: int) -> dict:
    event = copy.deepcopy(template)
    event["Timestamp"] = time.isoformat()
    event["DeviceId"] = f"device-sha-{device['external_id']}"
    event["DeviceName"] = f"{device['hostname']}.corp.local"
    event["AccountDomain"] = "CORP"
    event["AccountName"] = identity["username"]
    event["InitiatingProcessAccountName"] = identity["username"]
    event["FileName"] = file_name
    event["FolderPath"] = folder_path
    event["ProcessCommandLine"] = command_line
    event["InitiatingProcessFileName"] = "cmd.exe"
    event["InitiatingProcessFolderPath"] = "C:\\Windows\\System32\\cmd.exe"
    event["InitiatingProcessCommandLine"] = "cmd.exe /c dir"
    event["ReportId"] = report_id
    return event

def test_defender_rule_engine_against_realistic_process_replay(clean_db):
    identities, devices, _ = generate_inventory(SEED)
    for identity in identities:
        upsert_identity(identity["external_id"], identity["username"], identity["display_name"])
    for device in devices:
        upsert_device(device["external_id"], device["hostname"], device["device_type"])

    events = generate_benign_defender_events(SEED, identities, devices, count=1000, start_time=START_TIME)
    events = inject_lolbin_then_persistence_scenario(events, SEED, identities, devices, at_index=len(events) // 3)
    events = inject_shadow_copy_then_admin_scenario(events, SEED, identities, devices, at_index=2 * len(events) // 3)
    events.sort(key=lambda e: e["Timestamp"])

    # Controller ruling: neither injected scenario above is a true positive for DEFEND-012/013
    # (both count_threshold), so build two small synthetic bursts here directly, each confined to
    # its own host, distinct from both the lolbin/shadow-copy scenario host (ws-001, picked by the
    # injectors' own rng) and from each other, so correlation stays unambiguous. Both bursts are
    # timestamped well after the rest of the replay so they can't pick up stray benign events from
    # the random stream into their count windows.
    template = events[0]
    last_time = datetime.fromisoformat(events[-1]["Timestamp"])
    discovery_identity = identities[0]
    discovery_device = next(d for d in devices if d["hostname"] == "desk-002")
    discovery_commands = [
        ("whoami.exe", "C:\\Windows\\System32\\whoami.exe", "whoami.exe /all"),
        ("nltest.exe", "C:\\Windows\\System32\\nltest.exe", "nltest.exe /dsgetdc:corp.local"),
        ("net.exe", "C:\\Windows\\System32\\net.exe", "net.exe view"),
        ("systeminfo.exe", "C:\\Windows\\System32\\systeminfo.exe", "systeminfo.exe"),
    ]
    discovery_start = last_time + timedelta(days=1)
    discovery_burst = [
        _build_burst_event(template, discovery_identity, discovery_device, discovery_start + timedelta(minutes=i), file_name, folder_path, command_line, 900000 + i)
        for i, (file_name, folder_path, command_line) in enumerate(discovery_commands)
    ]

    # 12 events a minute apart, all inside DEFEND-013's 15-minute window: crosses min_count=10 at the
    # 10th, and the 11th/12th prove it doesn't re-fire on the same covered window.
    volume_identity = identities[1]
    volume_device = next(d for d in devices if d["hostname"] == "desk-003")
    volume_start = last_time + timedelta(days=2)
    volume_burst = [
        _build_burst_event(template, volume_identity, volume_device, volume_start + timedelta(minutes=i), "chrome.exe", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "chrome.exe", 910000 + i)
        for i in range(12)
    ]

    events = events + discovery_burst + volume_burst

    seed_rules()

    for raw_event in events:
        result = ingest_defender_events([raw_event])
        for normalized_event in result["normalized_events"]:
            evaluate_rules_for_event(normalized_event)

    with Session(engine) as session:
        findings = session.exec(select(Finding)).all()
        incidents = session.exec(select(Incident)).all()
        links = session.exec(select(IncidentFinding)).all()

    # Each injected end-event (the schtasks/create and the net/administrators events) independently
    # satisfies its own match-kind rule (DEFEND-009, DEFEND-010) AND serves as the sequence rule's
    # end-event (DEFEND-014, DEFEND-015) — same double-firing shape as AD's AUTH-001+AUTH-002.
    # DEFEND-012/013 come from the two synthetic bursts above, not from the lolbin/shadow-copy scenarios.
    expected_rule_ids = {"DEFEND-005", "DEFEND-009", "DEFEND-014", "DEFEND-011", "DEFEND-010", "DEFEND-015", "DEFEND-012", "DEFEND-013"}
    by_rule = {rule_id: [f for f in findings if f.rule_id == rule_id] for rule_id in expected_rule_ids}
    other_findings = [f for f in findings if f.rule_id not in expected_rule_ids]

    for rule_id, rule_findings in by_rule.items():
        assert len(rule_findings) == 1, rule_id
    assert other_findings == []
    found = {rule_id: rule_findings[0] for rule_id, rule_findings in by_rule.items()}

    lolbin_host = found["DEFEND-005"].hostname
    assert lolbin_host is not None
    assert found["DEFEND-009"].hostname == lolbin_host
    assert found["DEFEND-014"].hostname == lolbin_host

    shadow_host = found["DEFEND-011"].hostname
    assert shadow_host is not None
    assert found["DEFEND-010"].hostname == shadow_host
    assert found["DEFEND-015"].hostname == shadow_host

    assert found["DEFEND-012"].hostname == f"{discovery_device['hostname']}.corp.local"
    assert len(found["DEFEND-012"].evidence_event_ids) == 3
    assert found["DEFEND-013"].hostname == f"{volume_device['hostname']}.corp.local"
    assert len(found["DEFEND-013"].evidence_event_ids) == 10

    assert len(incidents) == 2
    incident_findings = {}
    for link in links:
        incident_findings.setdefault(link.incident_id, set()).add(link.finding_id)
    assert sorted(incident_findings.values(), key=min) == sorted([
        {found["DEFEND-005"].id, found["DEFEND-014"].id},
        {found["DEFEND-011"].id, found["DEFEND-015"].id},
    ], key=min)

def test_meraki_rule_engine_against_realistic_network_replay(clean_db):
    identities, devices, leases = generate_inventory(SEED)
    for identity in identities:
        upsert_identity(identity["external_id"], identity["username"], identity["display_name"])
    for device in devices:
        primary_identity_id = device.get("primary_identity_id")
        owner = get_identity_by_external_id(primary_identity_id) if primary_identity_id else None
        upsert_device(device["external_id"], device["hostname"], device["device_type"], mac_address=device["mac_address"], primary_identity_id=owner.id if owner else None)
    for lease in leases:
        upsert_dhcp_lease(lease["mac"], lease["ip"], datetime.fromisoformat(lease["leased_at"]), datetime.fromisoformat(lease["expires_at"]))

    events = generate_benign_meraki_events(SEED, identities, devices, count=1000, start_time=START_TIME)
    events = inject_ids_alert_burst_scenario(events, SEED, identities, devices, at_index=len(events) // 3)
    events = inject_malicious_file_then_alert_scenario(events, SEED, identities, devices, at_index=2 * len(events) // 3)
    events.sort(key=lambda e: e["ts"])

    seed_rules()

    for raw_event in events:
        result = ingest_meraki_events([raw_event])
        for normalized_event in result["normalized_events"]:
            evaluate_rules_for_event(normalized_event)

    with Session(engine) as session:
        findings = session.exec(select(Finding)).all()
        incidents = session.exec(select(Incident)).all()
        links = session.exec(select(IncidentFinding)).all()

    # Each injected chain independently satisfies a match-kind rule as well as the burst/sequence
    # rule tracking it: MERAKI-009 fires on the malicious file_scanned event itself, and MERAKI-012
    # fires on the unblocked ids_alert that follows it from the same identity within the window -
    # same double-firing shape as AD's AUTH-001+AUTH-002 and Defender's DEFEND-009+DEFEND-014.
    expected_rule_ids = {"MERAKI-006", "MERAKI-009", "MERAKI-012"}
    by_rule = {rule_id: [f for f in findings if f.rule_id == rule_id] for rule_id in expected_rule_ids}
    other_findings = [f for f in findings if f.rule_id not in expected_rule_ids]

    for rule_id, rule_findings in by_rule.items():
        assert len(rule_findings) == 1, rule_id
    assert other_findings == []
    found = {rule_id: rule_findings[0] for rule_id, rule_findings in by_rule.items()}

    # MERAKI-012 is the sequence rule tracking MERAKI-009 (window: identity_id, 30 minutes) - its
    # firing should have created exactly one Incident linking the two findings, the mechanism
    # rule_engine._evaluate_rule's "sequence" branch exists for. MERAKI-006 is a standalone
    # count_threshold rule on a different, unrelated identity and isn't part of any incident.
    assert len(incidents) == 1
    linked_finding_ids = {link.finding_id for link in links}
    assert found["MERAKI-009"].id in linked_finding_ids
    assert found["MERAKI-012"].id in linked_finding_ids
    assert len({link.incident_id for link in links}) == 1

def _build_failed_login_event(identity: dict, device: dict, time) -> dict:
    return {
        "EventID": 4625,
        "TimeCreated": time.isoformat(),
        "Computer": f"{device['hostname']}.corp.local",
        "Channel": "Security",
        "EventData": {
            "TargetUserSid": "S-1-5-21-111111111-222222222-333333333-9999",
            "TargetUserName": identity["username"],
            "TargetDomainName": "CORP",
            "SubjectUserSid": "S-1-0-0",
            "SubjectLogonId": "0x0",
            "Status": "0xC000006D",
            "SubStatus": "0xC000006A",
            "FailureReason": "%%2313",
            "LogonType": 3,
            "LogonProcessName": "NtLmSsp ",
            "AuthenticationPackageName": "NTLM",
            "WorkstationName": device["hostname"],
            "IpAddress": "203.0.113.50",
            "IpPort": 51000,
        },
    }

def _ids_alert_event(client_mac: str, blocked: bool) -> dict:
    return {
        "ts": "2026-01-01T12:00:00.000000Z", "eventType": "IDS Alert", "deviceMac": "aa:bb:cc:00:00:01",
        "clientMac": client_mac, "srcIp": "10.20.1.15", "destIp": "185.220.101.7", "protocol": "tcp",
        "classification": "Potentially Bad Traffic", "priority": "1", "message": "GPL SNMP public access tcp",
        "signature": "GPL SNMP public access tcp", "sigSource": "IDS-Alert", "ruleId": "meraki:intrusion/snort/GID/1/SID/1411",
        "blocked": blocked,
    }

def test_cross_source_rule_fires_on_ad_login_burst_then_meraki_alert_same_identity(clean_db):
    identities, devices, leases = generate_inventory(SEED)
    for identity in identities:
        upsert_identity(identity["external_id"], identity["username"], identity["display_name"])
    for device in devices:
        primary_identity_id = device.get("primary_identity_id")
        owner = get_identity_by_external_id(primary_identity_id) if primary_identity_id else None
        upsert_device(device["external_id"], device["hostname"], device["device_type"], mac_address=device["mac_address"], primary_identity_id=owner.id if owner else None)
    for lease in leases:
        upsert_dhcp_lease(lease["mac"], lease["ip"], datetime.fromisoformat(lease["leased_at"]), datetime.fromisoformat(lease["expires_at"]))

    seed_rules()

    chosen_identity = identities[0]
    chosen_device = next(d for d in devices if d["primary_identity_id"] == chosen_identity["external_id"])

    # AD side: 5 failed logins for chosen_identity, built directly (not via inject_failed_login_burst_scenario,
    # which picks its own identity internally and can't be forced to match)
    ad_events = [_build_failed_login_event(chosen_identity, chosen_device, START_TIME + timedelta(seconds=i)) for i in range(5)]
    for raw_event in ad_events:
        result = ingest_ad_events([raw_event])
        for normalized_event in result["normalized_events"]:
            evaluate_rules_for_event(normalized_event)

    # Meraki side: one unblocked IDS Alert from the same device's MAC, shortly after
    meraki_event = _ids_alert_event(client_mac=chosen_device["mac_address"], blocked=False)
    meraki_event["ts"] = (START_TIME + timedelta(minutes=2)).isoformat()
    result = ingest_meraki_events([meraki_event])
    for normalized_event in result["normalized_events"]:
        evaluate_rules_for_event(normalized_event)

    with Session(engine) as session:
        xsrc_finding = session.exec(select(Finding).where(Finding.rule_id == "XSRC-001")).first()
        auth_finding = session.exec(select(Finding).where(Finding.rule_id == "AUTH-001")).first()
        incidents = session.exec(select(Incident)).all()
        links = session.exec(select(IncidentFinding)).all()

    chosen_identity_db_id = get_identity_by_external_id(chosen_identity["external_id"]).id

    assert auth_finding is not None
    assert xsrc_finding is not None
    assert xsrc_finding.identity_id == chosen_identity_db_id

    # XSRC-001 is the sequence rule chained off AUTH-001 (group_by identity_id) - its firing should
    # have created exactly one Incident linking the AD finding and the Meraki finding together, the
    # mechanism rule_engine._evaluate_rule's "sequence" branch exists for.
    assert len(incidents) == 1
    linked_finding_ids = {link.finding_id for link in links}
    assert auth_finding.id in linked_finding_ids
    assert xsrc_finding.id in linked_finding_ids
    assert len({link.incident_id for link in links}) == 1
