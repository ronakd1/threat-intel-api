import copy
import pytest
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
from simulator import live
from sqlmodel import Session, select
from database import engine, upsert_identity, upsert_device, upsert_dhcp_lease, get_identity_by_external_id, upsert_indicator
from models import Finding, Incident, IncidentFinding, NormalizedEvent
from simulator.inventory import generate_inventory
from simulator.ad_events import generate_benign_ad_events, inject_failed_login_burst_scenario, generate_benign_ad_extras
from simulator import ad_events as ad_sim
from simulator import defender_events as def_sim
from simulator.defender_events import generate_benign_defender_extras
from simulator.meraki_syslog import build_url_line
from simulator import meraki_events as mer_sim, meraki_syslog as sys_sim
from simulator.defender_events import generate_benign_defender_events, inject_lolbin_then_persistence_scenario, inject_shadow_copy_then_admin_scenario
import random
from simulator.meraki_events import MX_DEVICE_MAC, _meraki_ts, generate_benign_meraki_events, inject_ids_alert_burst_scenario, inject_malicious_file_then_alert_scenario, build_ids_alert_event, build_file_scanned_event, RULE_IDS_MESSAGES
from simulator.meraki_syslog import generate_benign_meraki_syslog, inject_lateral_scan_scenario, inject_denied_burst_scenario, inject_beaconing_scenario, inject_known_bad_ip_scenario, line_time
from connectors import ingest_ad_events, ingest_defender_events, ingest_meraki_events, ingest_meraki_syslog_lines
from rule_engine import evaluate_rules_for_event
from rules_seed import seed_rules
from simulator.cross_source import build_failed_login_event as _build_failed_login_event, build_ids_alert_event as _ids_alert_event, build_tls_decrypt_alert_event as _tls_decrypt_alert_event, build_defender_process_event as _defender_process_event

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

# the live 24h stream caught both: a teacher added to a class group, and a session ending right after someone else's burst
def test_non_sensitive_group_add_and_logoff_after_burst_stay_clean(clean_db):
    from simulator.ad_events import _build_group_membership_event, _build_logoff_event, SENSITIVE_GROUPS, NON_SENSITIVE_GROUP
    identities, devices, _ = generate_inventory(SEED)
    for identity in identities:
        upsert_identity(identity["external_id"], identity["username"], identity["display_name"])
    for device in devices:
        upsert_device(device["external_id"], device["hostname"], device["device_type"])
    seed_rules()

    events = inject_failed_login_burst_scenario(generate_benign_ad_events(SEED, identities, devices, count=1, start_time=START_TIME), SEED, identities, devices, at_index=0)
    events = [e for e in events if e["EventID"] == 4625]
    burst_end = max(datetime.fromisoformat(e["TimeCreated"]) for e in events)
    victim = next(i for i in identities if i["username"] == events[0]["EventData"]["TargetUserName"])
    victim_host = next(d for d in devices if d["hostname"] == events[0]["EventData"]["WorkstationName"])
    events.append(_build_logoff_event(burst_end + timedelta(seconds=30), victim, victim_host, "0x1a2b3c"))
    events.append(_build_group_membership_event(burst_end + timedelta(minutes=1), identities[0], identities[1], NON_SENSITIVE_GROUP))
    events.append(_build_group_membership_event(burst_end + timedelta(minutes=2), identities[0], identities[2], SENSITIVE_GROUPS[0]))

    for raw_event in events:
        for normalized_event in ingest_ad_events([raw_event])["normalized_events"]:
            evaluate_rules_for_event(normalized_event)

    with Session(engine) as session:
        fired = sorted(f.rule_id for f in session.exec(select(Finding)).all())
    assert fired == ["AUTH-001", "PRIV-001"]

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

    assert found["DEFEND-012"].hostname == discovery_device["hostname"]
    assert len(found["DEFEND-012"].evidence_event_ids) == 3
    assert found["DEFEND-013"].hostname == volume_device["hostname"]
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

    # no injector exists for MERAKI-015 (tls_decrypt_alert, 4 in 10 min per identity), so build its burst
    # directly, plus one-below-min_count bursts for both count_threshold rules (MERAKI-006: 4 IDS alerts in
    # 5 min, MERAKI-015: 3 TLS alerts in 10 min) that must stay quiet. Each on its own identity, a day apart,
    # after the replay ends so no benign event lands in their windows. TLS Decrypt Alert carries no
    # clientMac, so the true burst also proves identity resolution through the DHCP-lease path.
    # 5 events a minute apart: crosses min_count=4 at the 4th, the 5th proves no re-fire on the covered window
    last_time = datetime.fromisoformat(events[-1]["ts"])
    tls_identity = identities[2]
    tls_device = next(d for d in devices if d["hostname"] == "desk-003")
    tls_start = last_time + timedelta(days=1)
    tls_burst = [_tls_decrypt_alert_event(tls_device, tls_start + timedelta(minutes=i), 51000 + i) for i in range(5)]

    ids_boundary_identity = identities[3]
    ids_boundary_device = next(d for d in devices if d["hostname"] == "desk-004")
    ids_boundary_start = last_time + timedelta(days=2)
    ids_boundary = [_ids_alert_event(ids_boundary_device, ids_boundary_start + timedelta(minutes=i), blocked=True, priority="2", sid=2000 + i) for i in range(4)]

    tls_boundary_identity = identities[4]
    tls_boundary_device = next(d for d in devices if d["hostname"] == "desk-005")
    tls_boundary_start = last_time + timedelta(days=3)
    tls_boundary = [_tls_decrypt_alert_event(tls_boundary_device, tls_boundary_start + timedelta(minutes=i), 52000 + i) for i in range(3)]

    events = events + tls_burst + ids_boundary + tls_boundary

    seed_rules()

    for raw_event in events:
        result = ingest_meraki_events([raw_event])
        for normalized_event in result["normalized_events"]:
            evaluate_rules_for_event(normalized_event)

    with Session(engine) as session:
        findings = session.exec(select(Finding)).all()
        incidents = session.exec(select(Incident)).all()
        links = session.exec(select(IncidentFinding)).all()

    # The injected dropper (invoice_8812.exe, MS_EXE, AMP verdict Malicious) trips MERAKI-009/010/011 on
    # the one file_scanned event; the unblocked priority-1 MALWARE-CNC beacon that follows trips
    # MERAKI-001/004 on its own and MERAKI-012 as the sequence after MERAKI-009 - same double-firing
    # shape as AD's AUTH-001+AUTH-002 and Defender's DEFEND-009+DEFEND-014. MERAKI-006 comes from the
    # IDS burst injector, MERAKI-015 from the direct-built TLS burst above.
    expected_rule_ids = {"MERAKI-001", "MERAKI-004", "MERAKI-006", "MERAKI-009", "MERAKI-010", "MERAKI-011", "MERAKI-012", "MERAKI-015"}
    by_rule = {rule_id: [f for f in findings if f.rule_id == rule_id] for rule_id in expected_rule_ids}
    other_findings = [f for f in findings if f.rule_id not in expected_rule_ids]

    for rule_id, rule_findings in by_rule.items():
        assert len(rule_findings) == 1, rule_id
    assert other_findings == []
    found = {rule_id: rule_findings[0] for rule_id, rule_findings in by_rule.items()}

    tls_identity_db_id = get_identity_by_external_id(tls_identity["external_id"]).id
    assert found["MERAKI-015"].identity_id == tls_identity_db_id
    assert len(found["MERAKI-015"].evidence_event_ids) == 4

    ids_boundary_db_id = get_identity_by_external_id(ids_boundary_identity["external_id"]).id
    tls_boundary_db_id = get_identity_by_external_id(tls_boundary_identity["external_id"]).id
    assert found["MERAKI-006"].identity_id not in (ids_boundary_db_id, tls_identity_db_id, tls_boundary_db_id)
    assert [f for f in findings if f.identity_id in (ids_boundary_db_id, tls_boundary_db_id)] == []

    # MERAKI-012 is the sequence rule tracking MERAKI-009 (window: identity_id, 30 minutes) - its
    # firing should have created exactly one Incident linking the two findings, the mechanism
    # rule_engine._evaluate_rule's "sequence" branch exists for. MERAKI-006 is a standalone
    # count_threshold rule on a different, unrelated identity and isn't part of any incident.
    assert len(incidents) == 1
    linked_finding_ids = {link.finding_id for link in links}
    assert found["MERAKI-009"].id in linked_finding_ids
    assert found["MERAKI-012"].id in linked_finding_ids
    assert len({link.incident_id for link in links}) == 1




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

    ad_events = generate_benign_ad_events(SEED, identities, devices, count=1000, start_time=START_TIME)
    meraki_events = generate_benign_meraki_events(SEED, identities, devices, count=1000, start_time=START_TIME)

    chosen_identity = identities[0]
    chosen_device = next(d for d in devices if d["primary_identity_id"] == chosen_identity["external_id"])

    # both sides built directly (inject_failed_login_burst_scenario picks its own identity internally and
    # can't be forced to match), anchored mid-way through the Meraki stream - AD's benign stream runs far
    # longer, so this point sits inside both sources' noise
    burst_start = datetime.fromisoformat(meraki_events[len(meraki_events) // 2]["ts"]) + timedelta(seconds=5)
    ad_events = ad_events + [_build_failed_login_event(chosen_identity, chosen_device, burst_start + timedelta(seconds=i)) for i in range(5)]
    # priority "2", not "1": an unblocked priority-1 alert would also fire MERAKI-004 on its own, and this
    # test is about the cross-source sequence, not a second standalone detection on the same event
    meraki_events = meraki_events + [_ids_alert_event(chosen_device, burst_start + timedelta(minutes=2), blocked=False, priority="2", sid=1411)]

    replay = [("ad", e, datetime.fromisoformat(e["TimeCreated"])) for e in ad_events]
    replay += [("meraki", e, datetime.fromisoformat(e["ts"])) for e in meraki_events]
    replay.sort(key=lambda r: r[2])

    seed_rules()

    for source, raw_event, _ in replay:
        ingest = ingest_ad_events if source == "ad" else ingest_meraki_events
        result = ingest([raw_event])
        for normalized_event in result["normalized_events"]:
            evaluate_rules_for_event(normalized_event)

    with Session(engine) as session:
        findings = session.exec(select(Finding)).all()
        incidents = session.exec(select(Incident)).all()
        links = session.exec(select(IncidentFinding)).all()

    expected_rule_ids = {"AUTH-001", "XSRC-001"}
    by_rule = {rule_id: [f for f in findings if f.rule_id == rule_id] for rule_id in expected_rule_ids}
    other_findings = [f for f in findings if f.rule_id not in expected_rule_ids]

    for rule_id, rule_findings in by_rule.items():
        assert len(rule_findings) == 1, rule_id
    assert other_findings == []
    auth_finding = by_rule["AUTH-001"][0]
    xsrc_finding = by_rule["XSRC-001"][0]

    chosen_identity_db_id = get_identity_by_external_id(chosen_identity["external_id"]).id
    assert auth_finding.identity_id == chosen_identity_db_id
    assert xsrc_finding.identity_id == chosen_identity_db_id

    # XSRC-001 is the sequence rule chained off AUTH-001 (group_by identity_id) - its firing should
    # have created exactly one Incident linking the AD finding and the Meraki finding together, the
    # mechanism rule_engine._evaluate_rule's "sequence" branch exists for.
    assert len(incidents) == 1
    linked_finding_ids = {link.finding_id for link in links}
    assert auth_finding.id in linked_finding_ids
    assert xsrc_finding.id in linked_finding_ids
    assert len({link.incident_id for link in links}) == 1

def _sync_inventory(identities, devices, leases):
    for identity in identities:
        upsert_identity(identity["external_id"], identity["username"], identity["display_name"])
    for device in devices:
        primary_identity_id = device.get("primary_identity_id")
        owner = get_identity_by_external_id(primary_identity_id) if primary_identity_id else None
        upsert_device(device["external_id"], device["hostname"], device["device_type"], mac_address=device["mac_address"], primary_identity_id=owner.id if owner else None)
    for lease in leases:
        upsert_dhcp_lease(lease["mac"], lease["ip"], datetime.fromisoformat(lease["leased_at"]), datetime.fromisoformat(lease["expires_at"]))

# counts: rules expected to fire more than once in the replay, e.g. DEFEND-021 on each of two comsvcs dumps
def _findings_by_rule(expected_rule_ids, counts=None):
    counts = counts or {}
    expected_rule_ids = set(expected_rule_ids) | set(counts)
    with Session(engine) as session:
        findings = session.exec(select(Finding)).all()
        incidents = session.exec(select(Incident)).all()
        links = session.exec(select(IncidentFinding)).all()
    by_rule = {rule_id: [f for f in findings if f.rule_id == rule_id] for rule_id in expected_rule_ids}
    for rule_id, rule_findings in by_rule.items():
        assert len(rule_findings) == counts.get(rule_id, 1), rule_id
    assert [f.rule_id for f in findings if f.rule_id not in expected_rule_ids] == []
    return {rule_id: rule_findings[0] for rule_id, rule_findings in by_rule.items()}, incidents, links

def test_meraki_syslog_replay(clean_db):
    identities, devices, leases = generate_inventory(SEED)
    _sync_inventory(identities, devices, leases)
    upsert_indicator("ipv4", "198.51.100.77", START_TIME)

    lines = generate_benign_meraki_syslog(SEED, identities, devices, count=2000, start_time=START_TIME)
    lines = inject_lateral_scan_scenario(lines, SEED, identities, devices, at_index=400)
    lines = inject_denied_burst_scenario(lines, SEED, identities, devices, at_index=800)
    lines = inject_beaconing_scenario(lines, SEED, identities, devices, at_index=1200)
    lines = inject_known_bad_ip_scenario(lines, SEED, identities, devices, at_index=1600, bad_ip="198.51.100.77")
    lines.sort(key=line_time)

    seed_rules()
    for line in lines:
        for normalized_event in ingest_meraki_syslog_lines([line])["normalized_events"]:
            evaluate_rules_for_event(normalized_event)

    # 2000 benign lines of DNS/web/NTP/filtered-site traffic stay clean; each injector trips exactly its rule
    found, incidents, _ = _findings_by_rule({"MERAKI-016", "MERAKI-017", "MERAKI-022", "MERAKI-025"})
    assert len({f.src_ip for f in found.values()}) == 4
    assert all(f.src_ip for f in found.values())
    assert len({f.hostname for f in found.values()}) == 4 and all(f.hostname for f in found.values())
    assert incidents == []


def test_cross_source_defender_meraki_replay(clean_db):
    identities, devices, leases = generate_inventory(SEED)
    _sync_inventory(identities, devices, leases)
    owner = {i["external_id"]: i for i in identities}
    workstations = [d for d in devices if d["device_type"] == "workstation"]
    c2_host, dropper_host = workstations[10], workstations[11]

    defender_events = generate_benign_defender_events(SEED, identities, devices, count=1000, start_time=START_TIME)
    meraki_events = generate_benign_meraki_events(SEED, identities, devices, count=1000, start_time=START_TIME)
    anchor = datetime.fromisoformat(meraki_events[len(meraki_events) // 2]["ts"]) + timedelta(seconds=5)
    rng = random.Random(SEED)

    # chain 1: encoded PowerShell (Defender) then a blocked C2 beacon from the same host (MX IDS)
    defender_events.append(_defender_process_event(c2_host, owner[c2_host["primary_identity_id"]], anchor, "powershell.exe",
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA", 990001))
    meraki_events.append(build_ids_alert_event(rng, anchor + timedelta(minutes=2), c2_host, RULE_IDS_MESSAGES["MALWARE-CNC"], "1", True, "198.51.100.23"))

    # chain 2: AMP flags a malicious download (MX) then a binary runs from Temp on that host (Defender)
    meraki_events.append(build_file_scanned_event(rng, anchor + timedelta(minutes=5), dropper_host, "MS_EXE", "http://cdn-dl.example.net/payload/update.exe",
        "Malicious", "Blocked", "W32.Agent.Trojan::1201", "198.51.100.23"))
    defender_events.append(_defender_process_event(dropper_host, owner[dropper_host["primary_identity_id"]], anchor + timedelta(minutes=8), "update.exe",
        f"C:\\Users\\{dropper_host['primary_identity_id']}\\AppData\\Local\\Temp\\update.exe", "update.exe /silent", 990002))

    replay = [("defender", e, datetime.fromisoformat(e["Timestamp"])) for e in defender_events]
    replay += [("meraki", e, datetime.fromisoformat(e["ts"])) for e in meraki_events]
    replay.sort(key=lambda r: r[2])

    seed_rules()
    for source, raw_event, _ in replay:
        ingest = ingest_defender_events if source == "defender" else ingest_meraki_events
        for normalized_event in ingest([raw_event])["normalized_events"]:
            evaluate_rules_for_event(normalized_event)

    # each chain's events also trip their own standalone rules: the beacon is a MALWARE-CNC IDS hit
    # (MERAKI-001), the dropper is a Malicious MS_EXE (MERAKI-009/011), the Temp binary DEFEND-008
    found, incidents, links = _findings_by_rule({"DEFEND-005", "MERAKI-001", "XSRC-002", "MERAKI-009", "MERAKI-011", "DEFEND-008", "XSRC-003"})
    assert {found[r].hostname for r in ("DEFEND-005", "MERAKI-001", "XSRC-002")} == {c2_host["hostname"]}
    assert {found[r].hostname for r in ("MERAKI-009", "DEFEND-008", "XSRC-003")} == {dropper_host["hostname"]}

    assert len(incidents) == 2
    incident_findings = {}
    for link in links:
        incident_findings.setdefault(link.incident_id, set()).add(link.finding_id)
    assert sorted(incident_findings.values(), key=min) == sorted([
        {found["DEFEND-005"].id, found["XSRC-002"].id},
        {found["MERAKI-009"].id, found["XSRC-003"].id},
    ], key=min)

def test_three_source_identity_incident_replay(clean_db):
    identities, devices, leases = generate_inventory(SEED)
    _sync_inventory(identities, devices, leases)
    host = [d for d in devices if d["device_type"] == "workstation"][12]
    owner = next(i for i in identities if i["external_id"] == host["primary_identity_id"])

    ad = generate_benign_ad_events(SEED, identities, devices, count=1000, start_time=START_TIME)
    defender = generate_benign_defender_events(SEED, identities, devices, count=1000, start_time=START_TIME)
    meraki = generate_benign_meraki_events(SEED, identities, devices, count=1000, start_time=START_TIME)
    anchor = datetime.fromisoformat(meraki[len(meraki) // 2]["ts"]) + timedelta(seconds=5)

    # brute force then success (AD), encoded PowerShell (Defender), dynamic-DNS callback (MX) - one identity throughout
    failures = [_build_failed_login_event(owner, host, anchor + timedelta(seconds=i)) for i in range(5)]
    success = copy.deepcopy(failures[-1])
    success["EventID"] = 4624
    success["TimeCreated"] = (anchor + timedelta(seconds=30)).isoformat()
    success["EventData"]["Status"] = success["EventData"]["SubStatus"] = "0x0"
    ad += failures + [success]
    defender.append(_defender_process_event(host, owner, anchor + timedelta(minutes=5), "powershell.exe",
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA", 990101))
    meraki.append(_tls_decrypt_alert_event(host, anchor + timedelta(minutes=10), 51515, server_name="c2-relay.duckdns.org", nbar_application="unknown"))

    replay = [("ad", e, datetime.fromisoformat(e["TimeCreated"])) for e in ad]
    replay += [("defender", e, datetime.fromisoformat(e["Timestamp"])) for e in defender]
    replay += [("meraki", e, datetime.fromisoformat(e["ts"])) for e in meraki]
    replay.sort(key=lambda r: r[2])

    seed_rules()
    ingest = {"ad": ingest_ad_events, "defender": ingest_defender_events, "meraki": ingest_meraki_events}
    for source, raw_event, _ in replay:
        for normalized_event in ingest[source]([raw_event])["normalized_events"]:
            evaluate_rules_for_event(normalized_event)

    found, incidents, links = _findings_by_rule({"AUTH-001", "AUTH-002", "DEFEND-005", "XSRC-004", "MERAKI-013", "XSRC-005"})
    assert len(incidents) == 1
    assert {l.finding_id for l in links} == {found[r].id for r in ("AUTH-001", "AUTH-002", "XSRC-004", "XSRC-005")}
    owner_id = get_identity_by_external_id(host["primary_identity_id"]).id
    assert {found[r].identity_id for r in ("AUTH-002", "XSRC-004", "XSRC-005")} == {owner_id}
    with Session(engine) as session:
        sources = {session.get(NormalizedEvent, eid).source for r in ("AUTH-001", "XSRC-004", "XSRC-005") for eid in found[r].evidence_event_ids}
    assert sources == {"ad", "defender", "meraki"}

def test_ad_new_telemetry_replay(clean_db):
    identities, devices, leases = generate_inventory(SEED)
    _sync_inventory(identities, devices, leases)
    ws = [d for d in devices if d["device_type"] == "workstation"]
    owner = {i["external_id"]: i for i in identities}
    who = lambda i: owner[ws[i]["primary_identity_id"]]
    server = next(d["hostname"] for d in devices if d["device_type"] == "server")

    extras = generate_benign_ad_extras(SEED, identities, devices, count=1500, start_time=START_TIME)
    events = generate_benign_ad_events(SEED, identities, devices, count=1500, start_time=START_TIME) + extras
    anchor = datetime.fromisoformat(extras[len(extras) // 2]["TimeCreated"])
    at = lambda hours: anchor + timedelta(hours=hours)

    # one scenario per host, hours apart so no two share a window
    events += ad_sim.scenario_lockout_burst(at(0), who(0), ws[0])
    events += ad_sim.scenario_student_rdp_server(at(2), who(1), ws[1], server)
    events += ad_sim.scenario_student_dc_logon(at(4), who(2), ws[2])
    events += ad_sim.scenario_kerberoasting(at(6), who(3), ws[3], devices)
    events += ad_sim.scenario_asrep_roast(at(8), who(4), ws[4])
    events += ad_sim.scenario_admin_add_log_cleared(at(10), who(5), ws[5])
    events += ad_sim.scenario_universal_admin_add(at(12), who(6), who(6))
    events += ad_sim.scenario_account_creation_burst(at(14), who(8))
    events += ad_sim.scenario_backdoor_account(at(16), who(9), ws[9])
    events += ad_sim.scenario_overpass_the_hash(at(18), who(7), ws[7])
    events.sort(key=lambda e: datetime.fromisoformat(e["TimeCreated"]))

    seed_rules()
    for raw_event in events:
        for normalized_event in ingest_ad_events([raw_event])["normalized_events"]:
            evaluate_rules_for_event(normalized_event)

    found, incidents, links = _findings_by_rule({"AUTH-001", "AUTH-002", "AUTH-017", "AUTH-018", "AUTH-019", "AUTH-020", "KERB-001", "KERB-002", "KERB-003",
                                                 "AUDIT-001", "AUDIT-002", "PRIV-002", "PRIV-003", "ACCT-001", "ACCT-002"})
    assert found["AUTH-017"].hostname == ws[0]["hostname"]
    assert found["KERB-002"].identity_id == get_identity_by_external_id(ws[3]["primary_identity_id"]).id
    assert found["KERB-001"].identity_id == get_identity_by_external_id(ws[7]["primary_identity_id"]).id
    assert found["ACCT-001"].identity_id == get_identity_by_external_id(ws[8]["primary_identity_id"]).id
    assert len(incidents) == 3
    groups = {}
    for link in links:
        groups.setdefault(link.incident_id, set()).add(link.finding_id)
    assert sorted(groups.values(), key=min) == sorted([
        {found["AUTH-017"].id, found["AUTH-018"].id},
        {found["AUTH-001"].id, found["AUTH-002"].id, found["ACCT-002"].id},
        {found["PRIV-002"].id, found["AUDIT-002"].id},
    ], key=min)

def _replay_sources(tagged):
    ingest = {"ad": ingest_ad_events, "defender": ingest_defender_events, "meraki": ingest_meraki_events, "meraki_syslog": ingest_meraki_syslog_lines}
    stamp = {"ad": lambda e: datetime.fromisoformat(e["TimeCreated"]), "defender": lambda e: datetime.fromisoformat(e["Timestamp"]),
             "meraki": lambda e: datetime.fromisoformat(e["ts"]), "meraki_syslog": line_time}
    replay = sorted(((source, e) for source, batch in tagged.items() for e in batch), key=lambda r: stamp[r[0]](r[1]))
    seed_rules()
    for source, raw_event in replay:
        for normalized_event in ingest[source]([raw_event])["normalized_events"]:
            evaluate_rules_for_event(normalized_event)

def test_defender_new_telemetry_replay(clean_db):
    identities, devices, leases = generate_inventory(SEED)
    _sync_inventory(identities, devices, leases)
    ws = [d for d in devices if d["device_type"] == "workstation"]
    owner = {i["external_id"]: i for i in identities}
    who = lambda i: owner[ws[i]["primary_identity_id"]]

    extras = generate_benign_defender_extras(SEED, identities, devices, count=1500, start_time=START_TIME)
    events = generate_benign_defender_events(SEED, identities, devices, count=1500, start_time=START_TIME) + extras
    anchor = datetime.fromisoformat(extras[len(extras) // 2]["Timestamp"])
    scenarios = [def_sim.scenario_run_key, def_sim.scenario_defender_disabled, def_sim.scenario_startup_drop, def_sim.scenario_ransomware,
                 def_sim.scenario_lsass_comsvcs, def_sim.scenario_procdump_lsass, def_sim.scenario_log_wipe, def_sim.scenario_powershell_public,
                 def_sim.scenario_bad_port, def_sim.scenario_encoded_ps_run_key]
    for i, scenario in enumerate(scenarios):
        events += scenario(anchor + timedelta(hours=2 * i), who(i), ws[i], 980000 + 100 * i)
    _replay_sources({"defender": events})

    found, incidents, links = _findings_by_rule({"DEFEND-005", "DEFEND-017", "DEFEND-018", "DEFEND-019", "DEFEND-020", "DEFEND-021", "DEFEND-022",
                                                 "DEFEND-023", "DEFEND-024", "DEFEND-025", "DEFEND-026", "DEFEND-027", "DEFEND-028"}, counts={"DEFEND-016": 2})
    assert found["DEFEND-019"].hostname == ws[3]["hostname"]
    assert found["DEFEND-025"].identity_id == get_identity_by_external_id(ws[7]["primary_identity_id"]).id
    groups = {}
    for link in links:
        groups.setdefault(link.incident_id, set()).add(link.finding_id)
    assert sorted(groups.values(), key=min) == sorted([{found["DEFEND-005"].id, found["DEFEND-027"].id}, {found["DEFEND-019"].id, found["DEFEND-028"].id}], key=min)

def test_cross_source_defender_new_replay(clean_db):
    identities, devices, leases = generate_inventory(SEED)
    _sync_inventory(identities, devices, leases)
    ws = [d for d in devices if d["device_type"] == "workstation"]
    owner = {i["external_id"]: i for i in identities}
    roaster, persist, exfil = ws[13], ws[14], ws[15]
    rng = random.Random(SEED)

    ad = generate_benign_ad_events(SEED, identities, devices, count=800, start_time=START_TIME) + generate_benign_ad_extras(SEED, identities, devices, count=800, start_time=START_TIME)
    defender = generate_benign_defender_events(SEED, identities, devices, count=800, start_time=START_TIME) + generate_benign_defender_extras(SEED, identities, devices, count=800, start_time=START_TIME)
    syslog = generate_benign_meraki_syslog(SEED, identities, devices, count=1500, start_time=START_TIME)
    anchor = line_time(syslog[len(syslog) // 2]) + timedelta(seconds=5)

    # kerberoasting by a staff account, then an LSASS dump under that same account
    ad += ad_sim.scenario_kerberoasting(anchor, owner[roaster["primary_identity_id"]], roaster, devices)
    defender += def_sim.scenario_lsass_comsvcs(anchor + timedelta(minutes=5), owner[roaster["primary_identity_id"]], roaster, 970001)
    # run-key persistence, then the host reaches a dynamic-DNS name
    defender += def_sim.scenario_run_key(anchor + timedelta(minutes=10), owner[persist["primary_identity_id"]], persist, 970002)
    syslog.append(build_url_line(rng, anchor + timedelta(minutes=15), persist, "198.51.100.40", "http://upd.duckdns.org/c"))
    # LSASS dump, then an upload to a file-sharing site from the same host
    defender += def_sim.scenario_lsass_comsvcs(anchor + timedelta(minutes=20), owner[exfil["primary_identity_id"]], exfil, 970003)
    syslog.append(build_url_line(rng, anchor + timedelta(minutes=25), exfil, "31.216.145.5", "https://mega.nz/file/upload"))

    _replay_sources({"ad": ad, "defender": defender, "meraki_syslog": syslog})

    found, incidents, links = _findings_by_rule({"KERB-002", "XSRC-006", "DEFEND-016", "XSRC-008", "XSRC-009", "MERAKI-030"}, counts={"DEFEND-021": 2})
    assert found["XSRC-006"].identity_id == get_identity_by_external_id(roaster["primary_identity_id"]).id
    assert (found["XSRC-008"].hostname, found["XSRC-009"].hostname) == (persist["hostname"], exfil["hostname"])
    assert len(incidents) == 3

def test_meraki_new_rules_replay(clean_db):
    identities, devices, leases = generate_inventory(SEED)
    _sync_inventory(identities, devices, leases)
    ws = [d for d in devices if d["device_type"] == "workstation"]

    meraki = generate_benign_meraki_events(SEED, identities, devices, count=1500, start_time=START_TIME)
    syslog = generate_benign_meraki_syslog(SEED, identities, devices, count=3000, start_time=START_TIME)
    anchor = datetime.fromisoformat(meraki[len(meraki) // 2]["ts"]) + timedelta(seconds=5)
    at = lambda hours: anchor + timedelta(hours=hours)

    meraki += mer_sim.scenario_cryptominer_ids(at(0), ws[16])
    meraki += mer_sim.scenario_lnk_download(at(2), ws[17])
    syslog += sys_sim.scenario_tor_site(at(4), ws[18])
    syslog += sys_sim.scenario_mining_pool(at(6), ws[19])
    syslog += sys_sim.scenario_outbound_ssh(at(8), ws[20])
    syslog += sys_sim.scenario_file_sharing(at(10), ws[21])
    meraki += mer_sim.scenario_malicious_document(at(12), ws[22])
    syslog += sys_sim.scenario_tor_site(at(12) + timedelta(minutes=4), ws[22])

    _replay_sources({"meraki": meraki, "meraki_syslog": syslog})

    found, incidents, links = _findings_by_rule({"MERAKI-026", "MERAKI-028", "MERAKI-029", "MERAKI-030", "MERAKI-031", "MERAKI-009", "MERAKI-032"}, counts={"MERAKI-027": 2})
    assert [found[r].hostname for r in ("MERAKI-026", "MERAKI-031", "MERAKI-028", "MERAKI-029", "MERAKI-030", "MERAKI-032")] == [ws[i]["hostname"] for i in (16, 17, 19, 20, 21, 22)]
    assert len(incidents) == 1

# ---- live mode (simulator/live.py) ----

LIVE_INGEST = {"ad": ingest_ad_events, "defender": ingest_defender_events, "meraki": ingest_meraki_events, "meraki_syslog": ingest_meraki_syslog_lines}
LIVE_BAD_IP = "198.51.100.77"
# a Tuesday, 18:00 New York: the 24h before it holds a full school day plus an evening and a night
LIVE_NOW = datetime(2026, 12, 8, 18, 0, tzinfo=ZoneInfo("America/New_York")).astimezone(timezone.utc)

def _live_setup(monkeypatch):
    monkeypatch.setattr(live, "known_bad_ip", lambda: LIVE_BAD_IP)
    inventory = live.live_inventory(SEED, LIVE_NOW)
    _sync_inventory(*inventory)
    upsert_indicator("ipv4", LIVE_BAD_IP, LIVE_NOW)
    seed_rules()
    return inventory

def _replay_live(tagged):
    tagged.sort(key=lambda t: t[2])
    for source, raw_event, _ in tagged:
        for normalized_event in LIVE_INGEST[source]([raw_event])["normalized_events"]:
            evaluate_rules_for_event(normalized_event)

def _hour_with(name: str) -> int:
    end_hour = int(LIVE_NOW.timestamp()) // 3600
    return next(h for h in range(end_hour - 24 * 30, end_hour) if live.scenario_for_hour(h) == name)

# each scenario alone, no benign noise: it trips exactly the rules SCENARIOS says, on its own host/owner
@pytest.mark.parametrize("name", sorted(live.SCENARIOS))
def test_live_scenario_fires_exactly_its_rules(clean_db, monkeypatch, name):
    inventory = _live_setup(monkeypatch)
    hour = _hour_with(name)
    events = live.scenario_events(hour, inventory)
    assert set(events) == set(live.SCENARIOS[name]["sources"])
    _replay_live([(source, e, live.event_time(source, e)) for source, batch in events.items() for e in batch])

    with Session(engine) as session:
        findings = session.exec(select(Finding)).all()
    assert {f.rule_id for f in findings} == live.SCENARIOS[name]["rules"]
    plan = live.scenario_plan(hour, inventory)
    host = plan["host"]["hostname"]
    owner_id = get_identity_by_external_id(plan["owner"]["external_id"]).id
    assert all(f.hostname in (None, host) for f in findings)
    assert any(f.hostname == host or f.identity_id == owner_id for f in findings)

# connectors drain their backlogs independently, so one source's whole day can land before another's:
# a cross-source incident must still form when the later leg is ingested first
@pytest.mark.parametrize("name", ["xsrc_ad_meraki", "xsrc_defender_c2", "xsrc_meraki_dropper", "xsrc_three_source", "xsrc_kerberoast_lsass", "xsrc_run_key_ddns", "xsrc_lsass_exfil"])
@pytest.mark.parametrize("reverse", [False, True])
def test_live_cross_source_fires_in_any_source_order(clean_db, monkeypatch, name, reverse):
    inventory = _live_setup(monkeypatch)
    events = live.scenario_events(_hour_with(name), inventory)
    for source in sorted(events, reverse=reverse):
        batch = sorted(events[source], key=lambda e: live.event_time(source, e))
        for raw_event in batch:
            for normalized_event in LIVE_INGEST[source]([raw_event])["normalized_events"]:
                evaluate_rules_for_event(normalized_event)

    with Session(engine) as session:
        findings = session.exec(select(Finding)).all()
        incidents = session.exec(select(Incident)).all()
    assert {f.rule_id for f in findings} == live.SCENARIOS[name]["rules"]
    xsrc = [f for f in findings if f.rule_id.startswith("XSRC-")]
    assert len(xsrc) == len({r for r in live.SCENARIOS[name]["rules"] if r.startswith("XSRC-")})
    assert len(incidents) >= 1
    if name == "xsrc_three_source":
        assert len(incidents) == 1

# the correctness bar for live mode: a full day of benign traffic from all four streams, interleaved the way
# the connectors would see it, fires the scheduled scenarios' rules and nothing else
def test_live_stream_24h_fires_only_scheduled_scenarios(clean_db, monkeypatch):
    inventory = _live_setup(monkeypatch)
    window_start = LIVE_NOW - timedelta(hours=24)
    now_minute = int(LIVE_NOW.timestamp()) // 60

    tagged = [(source, e, live.event_time(source, e)) for source in live.SOURCES
              for minute in range(now_minute - 1440, now_minute) for e in live.events_for_minute(source, minute, inventory)]

    expected, scheduled = set(), []
    for hour in range(now_minute // 60 - 36, now_minute // 60 + 1):
        plan = live.scenario_plan(hour, inventory)
        if not plan:
            continue
        times = [live.event_time(s, e) for s, batch in live.scenario_events(hour, inventory).items() for e in batch]
        inside = [t for t in times if window_start <= t < LIVE_NOW]
        if not inside:
            continue
        # a scenario cut in half by the window edge would make the expected set a guess
        assert len(inside) == len(times), plan["name"]
        expected |= live.SCENARIOS[plan["name"]]["rules"]
        scheduled.append(plan["name"])

    assert len(set(scheduled)) >= 6
    assert "ad_long_session" in scheduled and any(name.startswith("xsrc_") for name in scheduled)

    _replay_live(tagged)

    with Session(engine) as session:
        findings = session.exec(select(Finding)).all()
    assert {f.rule_id for f in findings} == expected
