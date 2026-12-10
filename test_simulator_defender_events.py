from datetime import datetime, timezone
from simulator.inventory import generate_inventory
from simulator.defender_events import generate_benign_defender_events, inject_lolbin_then_persistence_scenario, inject_shadow_copy_then_admin_scenario

START_TIME = datetime(2026, 1, 1, tzinfo=timezone.utc)

def test_generate_benign_defender_events_never_matches_any_defend_rule_pattern():
    identities, devices, _ = generate_inventory(seed=42)
    events = generate_benign_defender_events(seed=42, identities=identities, devices=devices, count=500, start_time=START_TIME)
    for event in events:
        cmd = event["ProcessCommandLine"].lower()
        assert "-enc" not in cmd
        assert "bypass" not in cmd
        assert "administrators" not in cmd
        assert "/create" not in cmd
        assert "delete shadows" not in cmd
        assert "/i:http" not in cmd
        assert "urlcache" not in cmd
        assert "downloads" not in cmd
        assert "temp" not in event["FolderPath"].lower()
        if event["FileName"] in ("cmd.exe", "powershell.exe"):
            assert event["InitiatingProcessFileName"] not in ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe")

def test_inject_lolbin_then_persistence_scenario_produces_matching_pair():
    identities, devices, _ = generate_inventory(seed=42)
    events = generate_benign_defender_events(seed=42, identities=identities, devices=devices, count=100, start_time=START_TIME)
    events = inject_lolbin_then_persistence_scenario(events, seed=42, identities=identities, devices=devices, at_index=50)
    injected = events[51:53]
    assert "-enc" in injected[0]["ProcessCommandLine"].lower()
    assert "/create" in injected[1]["ProcessCommandLine"].lower()
    assert injected[0]["DeviceName"] == injected[1]["DeviceName"]

def test_inject_shadow_copy_then_admin_scenario_produces_matching_pair():
    identities, devices, _ = generate_inventory(seed=42)
    events = generate_benign_defender_events(seed=42, identities=identities, devices=devices, count=100, start_time=START_TIME)
    events = inject_shadow_copy_then_admin_scenario(events, seed=42, identities=identities, devices=devices, at_index=50)
    injected = events[51:53]
    assert "delete shadows" in injected[0]["ProcessCommandLine"].lower()
    assert "administrators" in injected[1]["ProcessCommandLine"].lower()
    assert injected[0]["DeviceName"] == injected[1]["DeviceName"]

from collections import Counter
from simulator.defender_events import generate_benign_defender_extras, build_registry_event, build_file_event, build_network_event, build_process_event
from normalization import normalize_defender_event

def _extras(count=5000):
    identities, devices, _ = generate_inventory(seed=42)
    return generate_benign_defender_extras(42, identities, devices, count=count, start_time=START_TIME)

def test_new_builders_emit_documented_columns_and_normalize():
    identities, devices, _ = generate_inventory(seed=42)
    who, host = identities[2], devices[0]
    reg = build_registry_event(1, START_TIME, who, host, "HKEY_CURRENT_USER\\Software\\Microsoft\\Teams", "LoggedInOnce", "1", "teams.exe")
    f = build_file_event(2, START_TIME, who, host, "FileRenamed", "a.docx", "C:\\Users\\x\\Documents\\a.docx", "winword.exe", previous_file_name="~WRL0001.tmp")
    net = build_network_event(3, START_TIME, who, host, "142.250.80.46", 443, "www.google.com", "chrome.exe")
    proc = build_process_event(4, START_TIME, who, host, "wevtutil.exe", "C:\\Windows\\System32\\wevtutil.exe", "wevtutil.exe cl Security")
    for event in (reg, f, net):
        assert "AccountName" not in event and event["InitiatingProcessAccountName"] == who["username"]
    assert net["RemoteIPType"] == "Public" and build_network_event(5, START_TIME, who, host, "10.10.10.53", 53, "", "svchost.exe")["RemoteIPType"] == "Private"
    assert f["PreviousFileName"] == "~WRL0001.tmp"
    assert [normalize_defender_event(e)["action"] for e in (reg, f, net, proc)] == ["registry_value_set", "file_renamed", "connection", "process_created"]

def test_benign_extras_carry_every_new_action_type():
    assert {"RegistryValueSet", "FileCreated", "FileRenamed", "ConnectionSuccess"} <= set(Counter(e["ActionType"] for e in _extras()))

def test_benign_extras_never_look_like_an_attack():
    events = _extras()
    assert not [e for e in events if "\\currentversion\\run" in e.get("RegistryKey", "").lower() and e["InitiatingProcessFileName"] not in ("onedrive.exe", "teams.exe")]
    assert not [e for e in events if e.get("RegistryValueName") in ("DisableAntiSpyware", "DisableRealtimeMonitoring")]
    assert not [e for e in events if "decrypt" in e.get("FileName", "").lower() or "\\startup\\" in e.get("FolderPath", "").lower()]
    assert not [e for e in events if e.get("RemotePort") in (4444, 6667, 1337)]
    assert not [e for e in events if e["ActionType"] == "ConnectionSuccess" and e["InitiatingProcessFileName"] == "powershell.exe" and e["RemoteIPType"] == "Public"]
    assert len({e["ReportId"] for e in events}) == len(events)

def test_benign_extras_include_onedrive_and_teams_run_key_writes():
    events = _extras()
    run_writers = {e["InitiatingProcessFileName"] for e in events if "\\currentversion\\run" in e.get("RegistryKey", "").lower()}
    assert {"onedrive.exe", "teams.exe"} <= run_writers

def test_defender_policy_values_are_dwords():
    from simulator.defender_events import scenario_defender_disabled
    identities, devices, _ = generate_inventory(42)
    [event] = scenario_defender_disabled(datetime(2026, 1, 1, tzinfo=timezone.utc), identities[3], devices[0], 1)
    assert (event["RegistryValueType"], event["RegistryValueData"]) == ("Dword", "1")
