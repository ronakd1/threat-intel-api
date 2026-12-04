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
