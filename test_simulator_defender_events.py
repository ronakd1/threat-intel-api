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
