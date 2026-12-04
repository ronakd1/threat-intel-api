from datetime import datetime, timezone
from simulator.inventory import generate_inventory
from simulator.meraki_events import generate_benign_meraki_events, inject_ids_alert_burst_scenario, inject_malicious_file_then_alert_scenario

START_TIME = datetime(2026, 1, 1, tzinfo=timezone.utc)

def test_generate_benign_meraki_events_never_matches_any_meraki_rule_pattern():
    identities, devices, leases = generate_inventory(seed=42)
    events = generate_benign_meraki_events(seed=42, identities=identities, devices=devices, count=500, start_time=START_TIME)
    for event in events:
        text = " ".join(str(event.get(f, "")) for f in ("message", "signature", "uri", "disposition")).lower()
        for forbidden in ("trojan", "exploit kit", "scan", "policy violation", "information leak", "botnet",
                          "unsupported cipher", "decrypt failed", "malicious", ".exe", "invoice"):
            assert forbidden not in text
        if event["eventType"] == "IDS Alert":
            assert not (event["blocked"] is False and event["priority"] == "1")

def test_inject_ids_alert_burst_scenario_produces_matching_burst():
    identities, devices, leases = generate_inventory(seed=42)
    events = generate_benign_meraki_events(seed=42, identities=identities, devices=devices, count=100, start_time=START_TIME)
    events = inject_ids_alert_burst_scenario(events, seed=42, identities=identities, devices=devices, at_index=50)
    burst = [e for e in events if e.get("_injected_burst")]
    assert len(burst) >= 1
    macs = {e["clientMac"] for e in burst}
    assert len(macs) == 1
    for event in burst:
        assert event["eventType"] == "IDS Alert"

def test_inject_malicious_file_then_alert_scenario_produces_matching_pair():
    identities, devices, leases = generate_inventory(seed=42)
    events = generate_benign_meraki_events(seed=42, identities=identities, devices=devices, count=100, start_time=START_TIME)
    events = inject_malicious_file_then_alert_scenario(events, seed=42, identities=identities, devices=devices, at_index=50)
    injected = events[51:53]
    assert injected[0]["eventType"] == "File Scanned"
    assert injected[0]["disposition"] == "malicious"
    assert injected[1]["eventType"] == "IDS Alert"
    assert injected[1]["blocked"] is False
    assert injected[0]["clientMac"] == injected[1]["clientMac"]
