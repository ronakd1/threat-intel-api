import json
from pathlib import Path
from datetime import datetime, timezone
from simulator.inventory import generate_inventory
from simulator.ad_events import generate_benign_ad_events, inject_failed_login_burst_scenario, generate_benign_password_change_events, inject_mass_password_reset_scenario, generate_benign_group_membership_events, inject_privilege_escalation_scenario, inject_long_session_scenario, SENSITIVE_GROUPS

START_TIME = datetime(2026, 1, 1, tzinfo=timezone.utc)
FIXTURE_PATH = Path(__file__).parent / "simulator" / "fixtures" / "ad_brute_force_otrf.json"
REQUIRED_EVENTDATA_FIELDS = [
    "TargetUserSid", "TargetUserName", "TargetDomainName", "SubjectUserSid", "SubjectLogonId",
    "Status", "SubStatus", "FailureReason", "LogonType", "LogonProcessName",
    "AuthenticationPackageName", "WorkstationName", "IpAddress", "IpPort",
]

def test_generate_benign_ad_events_payloads_reference_real_identities_and_devices():
    identities, devices, _ = generate_inventory(42)
    usernames = {i["username"] for i in identities}
    hostnames = {d["hostname"] for d in devices}

    events = generate_benign_ad_events(42, identities, devices, count=50, start_time=START_TIME)

    assert len(events) >= 50
    for event in events:
        assert event["EventID"] in (4624, 4625, 4634)
        assert event["EventData"]["TargetUserName"] in usernames
        if event["EventID"] != 4634:
            assert event["EventData"]["WorkstationName"] in hostnames

def test_generate_benign_ad_events_same_seed_is_reproducible():
    identities, devices, _ = generate_inventory(42)

    first = generate_benign_ad_events(42, identities, devices, count=50, start_time=START_TIME)
    second = generate_benign_ad_events(42, identities, devices, count=50, start_time=START_TIME)

    assert first == second

def test_generate_benign_ad_events_never_has_more_than_two_consecutive_failures_per_account():
    identities, devices, _ = generate_inventory(42)
    events = generate_benign_ad_events(42, identities, devices, count=200, start_time=START_TIME)

    consecutive_failures = {}
    for event in events:
        username = event["EventData"]["TargetUserName"]
        if event["EventID"] == 4625:
            consecutive_failures[username] = consecutive_failures.get(username, 0) + 1
            assert consecutive_failures[username] <= 2
        else:
            consecutive_failures[username] = 0

def test_fixture_failure_template_has_every_required_field_present_and_nonempty():
    with open(FIXTURE_PATH) as f:
        fixture = json.load(f)

    event_data = fixture["failure_template"]["EventData"]
    for field in REQUIRED_EVENTDATA_FIELDS:
        assert field in event_data
        assert event_data[field] not in (None, "")

def test_inject_failed_login_burst_scenario_produces_burst_then_success_for_one_user():
    identities, devices, _ = generate_inventory(42)
    events = generate_benign_ad_events(42, identities, devices, count=30, start_time=START_TIME)

    injected = inject_failed_login_burst_scenario(events, seed=42, identities=identities, devices=devices, at_index=15)
    new_events = injected[16:22]

    assert len(new_events) == 6
    assert [e["EventID"] for e in new_events] == [4625, 4625, 4625, 4625, 4625, 4624]

    usernames = {i["username"] for i in identities}
    target_user = new_events[0]["EventData"]["TargetUserName"]
    assert target_user in usernames
    assert all(e["EventData"]["TargetUserName"] == target_user for e in new_events)

def test_inject_failed_login_burst_scenario_keeps_one_consistent_source_ip():
    identities, devices, _ = generate_inventory(42)
    events = generate_benign_ad_events(42, identities, devices, count=30, start_time=START_TIME)

    injected = inject_failed_login_burst_scenario(events, seed=42, identities=identities, devices=devices, at_index=15)
    new_events = injected[16:22]

    ips = {e["EventData"]["IpAddress"] for e in new_events}
    assert len(ips) == 1

def test_inject_failed_login_burst_scenario_is_a_pure_insert():
    identities, devices, _ = generate_inventory(42)
    events = generate_benign_ad_events(42, identities, devices, count=30, start_time=START_TIME)

    injected = inject_failed_login_burst_scenario(events, seed=42, identities=identities, devices=devices, at_index=15)

    assert len(injected) == len(events) + 6
    assert injected[:16] == events[:16]
    assert injected[22:] == events[16:]

def test_generate_benign_ad_events_4624_has_target_logon_id_4625_does_not():
    identities, devices, _ = generate_inventory(42)
    events = generate_benign_ad_events(42, identities, devices, count=200, start_time=START_TIME)

    for event in events:
        if event["EventID"] == 4624:
            assert "TargetLogonId" in event["EventData"]
        elif event["EventID"] == 4625:
            assert "TargetLogonId" not in event["EventData"]

def test_generate_benign_ad_events_most_logons_get_a_paired_logoff():
    identities, devices, _ = generate_inventory(42)
    events = generate_benign_ad_events(42, identities, devices, count=200, start_time=START_TIME)

    logon_ids = [e["EventData"]["TargetLogonId"] for e in events if e["EventID"] == 4624]
    logoff_ids = {e["EventData"]["TargetLogonId"] for e in events if e["EventID"] == 4634}

    paired = sum(1 for logon_id in logon_ids if logon_id in logoff_ids)
    assert paired / len(logon_ids) >= 0.70

def test_generate_benign_password_change_events_only_produces_4723_or_4724():
    identities, devices, _ = generate_inventory(42)
    usernames = {i["username"] for i in identities}

    events = generate_benign_password_change_events(42, identities, count=50, start_time=START_TIME)

    assert len(events) == 50
    for event in events:
        assert event["EventID"] in (4723, 4724)
        assert event["EventData"]["TargetUserName"] in usernames
        assert event["EventData"]["SubjectUserName"] in usernames

def test_generate_benign_password_change_events_4723_is_always_self_change():
    identities, devices, _ = generate_inventory(42)

    events = generate_benign_password_change_events(42, identities, count=200, start_time=START_TIME)

    for event in events:
        if event["EventID"] == 4723:
            assert event["EventData"]["SubjectUserName"] == event["EventData"]["TargetUserName"]

def test_inject_mass_password_reset_scenario_produces_two_resets_for_one_target():
    identities, devices, _ = generate_inventory(42)
    events = generate_benign_ad_events(42, identities, devices, count=30, start_time=START_TIME)

    injected = inject_mass_password_reset_scenario(events, seed=42, identities=identities, at_index=15)
    new_events = injected[16:18]

    assert len(injected) == len(events) + 2
    assert all(e["EventID"] == 4724 for e in new_events)
    target_names = {e["EventData"]["TargetUserName"] for e in new_events}
    assert len(target_names) == 1
    admin_names = {e["EventData"]["SubjectUserName"] for e in new_events}
    assert len(admin_names) == 1
    time_gap = datetime.fromisoformat(new_events[1]["TimeCreated"]) - datetime.fromisoformat(new_events[0]["TimeCreated"])
    assert time_gap.total_seconds() <= 600
    assert injected[:16] == events[:16]
    assert injected[18:] == events[16:]

def test_generate_benign_group_membership_events_never_targets_sensitive_group():
    identities, devices, _ = generate_inventory(42)

    events = generate_benign_group_membership_events(42, identities, count=50, start_time=START_TIME)

    assert len(events) == 50
    for event in events:
        assert event["EventID"] == 4728
        assert event["EventData"]["TargetUserName"] not in SENSITIVE_GROUPS

def test_generate_benign_group_membership_events_member_is_a_real_identity():
    identities, devices, _ = generate_inventory(42)
    usernames = {i["username"] for i in identities}

    events = generate_benign_group_membership_events(42, identities, count=50, start_time=START_TIME)

    for event in events:
        assert event["EventData"]["MemberName"] in usernames

def test_inject_privilege_escalation_scenario_targets_sensitive_group():
    identities, devices, _ = generate_inventory(42)
    events = generate_benign_ad_events(42, identities, devices, count=30, start_time=START_TIME)

    injected = inject_privilege_escalation_scenario(events, seed=42, identities=identities, at_index=15)
    new_events = injected[16:17]

    assert len(injected) == len(events) + 1
    assert new_events[0]["EventID"] == 4728
    assert new_events[0]["EventData"]["TargetUserName"] in SENSITIVE_GROUPS
    assert injected[:16] == events[:16]
    assert injected[17:] == events[16:]

def test_inject_long_session_scenario_shares_logon_id_and_identity():
    identities, devices, _ = generate_inventory(42)
    events = generate_benign_ad_events(42, identities, devices, count=30, start_time=START_TIME)

    injected = inject_long_session_scenario(events, seed=42, identities=identities, devices=devices, at_index=15)
    new_events = injected[16:18]

    assert len(injected) == len(events) + 2
    assert new_events[0]["EventID"] == 4624
    assert new_events[1]["EventID"] == 4634
    assert new_events[0]["EventData"]["TargetLogonId"] == new_events[1]["EventData"]["TargetLogonId"]
    assert new_events[0]["EventData"]["TargetUserName"] == new_events[1]["EventData"]["TargetUserName"]

def test_inject_long_session_scenario_gap_matches_duration_minutes():
    identities, devices, _ = generate_inventory(42)
    events = generate_benign_ad_events(42, identities, devices, count=30, start_time=START_TIME)

    injected = inject_long_session_scenario(events, seed=42, identities=identities, devices=devices, at_index=15, duration_minutes=600)
    new_events = injected[16:18]

    gap = datetime.fromisoformat(new_events[1]["TimeCreated"]) - datetime.fromisoformat(new_events[0]["TimeCreated"])
    assert gap.total_seconds() == 600 * 60

from collections import Counter
from simulator.ad_events import (generate_benign_ad_extras, IT_ADMIN_IDS, benign_extra_event, scenario_overpass_the_hash, build_lockout_event, build_account_created_event, build_group_add_event,
                                 build_tgt_request_event, build_service_ticket_event, build_log_cleared_event, build_logon_event)
from normalization import normalize_ad_event

def _extras(count=5000):
    identities, devices, _ = generate_inventory(42)
    return identities, devices, generate_benign_ad_extras(42, identities, devices, count=count, start_time=START_TIME)

def test_new_builders_emit_documented_fields():
    identities, devices, _ = generate_inventory(42)
    who, host = identities[3], devices[0]
    t = START_TIME
    assert list(build_lockout_event(t, who, host["hostname"])["EventData"]) == ["TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId"]
    created = build_account_created_event(t, who, "new.student")["EventData"]
    assert {"TargetUserName", "SamAccountName", "UserPrincipalName", "SubjectUserName", "UserAccountControl"} <= set(created)
    member = build_group_add_event(t, who, identities[4], "Administrators")["EventData"]
    assert member["MemberName"].startswith(f"CN={identities[4]['username']},")
    tgt = build_tgt_request_event(t, who, "10.10.20.11")["EventData"]
    assert (tgt["PreAuthType"], tgt["TicketEncryptionType"], tgt["IpAddress"]) == ("2", "0x12", "::ffff:10.10.20.11")
    tgs = build_service_ticket_event(t, who, "cifs/fileserver-026", "10.10.20.11")["EventData"]
    assert tgs["TargetUserName"] == f"{who['username']}@CORP.LOCAL"
    cleared = build_log_cleared_event(t, who)
    assert "EventData" not in cleared and cleared["UserData"]["LogFileCleared"]["SubjectUserName"] == who["username"]
    logon = build_logon_event(t, who, "fileserver-026", "10.10.30.14", 10, workstation="ws-012")
    assert (logon["EventID"], logon["Computer"], logon["EventData"]["WorkstationName"], logon["EventData"]["LogonType"]) == (4624, "fileserver-026.corp.local", "ws-012", 10)

def test_every_new_builder_normalizes():
    identities, _, _ = generate_inventory(42)
    who, t = identities[3], START_TIME
    for event in (build_lockout_event(t, who, "ws-011"), build_account_created_event(t, who, "x"), build_group_add_event(t, who, identities[4], "Administrators", event_id=4756),
                  build_tgt_request_event(t, who, "10.10.20.11"), build_service_ticket_event(t, who, "ldap/dc01", "10.10.20.11"), build_log_cleared_event(t, who),
                  build_logon_event(t, who, "dc01", "10.10.20.11", 3)):
        assert normalize_ad_event(event)["username"]

def test_benign_extras_carry_every_new_kind():
    _, _, events = _extras()
    assert {4740, 4720, 4768, 4769, 4732} <= set(Counter(e["EventID"] for e in events))

def test_benign_extras_never_look_like_an_attack():
    identities, _, events = _extras()
    data = [(e["EventID"], e.get("EventData", {})) for e in events]
    assert not [d for i, d in data if i == 4769 and d["TicketEncryptionType"] == "0x17"]
    assert not [d for i, d in data if i == 4768 and d["PreAuthType"] == "0"]
    assert not [i for i, _ in data if i in (1102, 4756)]
    assert not [d for i, d in data if i == 4732 and d["TargetUserName"] == "Administrators"]
    it_admins = {i["username"] for i in identities if i["external_id"] in IT_ADMIN_IDS}
    assert {d["SubjectUserName"] for i, d in data if i == 4720} <= it_admins

def test_benign_logons_never_come_from_the_student_vlan():
    identities, devices, _ = generate_inventory(42)
    events = generate_benign_ad_events(42, identities, devices, count=2000, start_time=START_TIME)
    assert not [e for e in events if e["EventID"] == 4624 and str(e["EventData"]["IpAddress"]).startswith("10.10.30.")]

def test_benign_extras_include_student_network_logons_to_the_dc():
    identities, devices, events = _extras()
    dc_logons = [e for e in events if e["EventID"] == 4624 and e["Computer"].startswith("dc01") and str(e["EventData"]["IpAddress"]).startswith("10.10.30.")]
    assert dc_logons and {e["EventData"]["LogonType"] for e in dc_logons} == {3}

def test_local_admin_scenario_emits_dash_member_like_real_4732():
    identities, devices, _ = generate_inventory(42)
    from simulator.ad_events import scenario_admin_add_log_cleared
    add = scenario_admin_add_log_cleared(START_TIME, identities[5], devices[5])[0]
    assert add["EventData"]["MemberName"] == "-"

def _creators(identities, devices, n=4000):
    import random
    rng = random.Random(7)
    events = [e for _ in range(n) for e in benign_extra_event(rng, START_TIME, identities, devices)]
    return {e["EventData"]["SubjectUserName"] for e in events if e["EventID"] == 4720}

def test_it_admins_stay_the_same_people_when_one_is_quieted():
    identities, devices, _ = generate_inventory(42)
    admins = [i for i in identities if i["external_id"] in IT_ADMIN_IDS]
    assert _creators(identities[1:], devices) == {admins[1]["username"]}

def test_no_account_creation_while_every_it_admin_is_quieted():
    identities, devices, _ = generate_inventory(42)
    assert _creators([i for i in identities if i["external_id"] not in IT_ADMIN_IDS], devices) == set()

def test_benign_lockouts_cluster_on_the_portal_server():
    _, devices, events = _extras(20000)
    callers = Counter(e["EventData"]["TargetDomainName"].lower() for e in events if e["EventID"] == 4740)
    top, top_count = callers.most_common(1)[0]
    assert top.startswith("appserver-") and top_count >= 0.4 * sum(callers.values())

def test_overpass_the_hash_is_an_rc4_tgt_with_preauth():
    identities, devices, _ = generate_inventory(42)
    [event] = scenario_overpass_the_hash(START_TIME, identities[3], devices[0])
    assert (event["EventID"], event["EventData"]["TicketEncryptionType"], event["EventData"]["PreAuthType"]) == (4768, "0x17", "2")
