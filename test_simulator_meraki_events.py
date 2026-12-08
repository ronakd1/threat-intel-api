import re
from datetime import datetime, timezone
from simulator.inventory import generate_inventory
from simulator.meraki_events import generate_benign_meraki_events, inject_ids_alert_burst_scenario, inject_malicious_file_then_alert_scenario, MX_DEVICE_MAC, RULE_IDS_MESSAGES

START_TIME = datetime(2026, 1, 1, tzinfo=timezone.utc)
BENIGN_IDS_CATEGORIES = {"PROTOCOL-DNS", "POLICY-OTHER", "POLICY-SOCIAL", "BROWSER-PLUGINS", "FILE-IDENTIFY"}
IP_PORT = r"\d+\.\d+\.\d+\.\d+:\d+"

def _benign(count=500):
    identities, devices, leases = generate_inventory(seed=42)
    return generate_benign_meraki_events(seed=42, identities=identities, devices=devices, count=count, start_time=START_TIME)

def test_mx_device_mac_is_the_inventory_mx_edge():
    _, devices, _ = generate_inventory(seed=42)
    assert MX_DEVICE_MAC == next(d["mac_address"] for d in devices if d["hostname"] == "mx-edge")

def test_benign_ids_alerts_match_real_dashboard_api_shape():
    alerts = [e for e in _benign() if e["eventType"] == "IDS Alert"]
    assert alerts
    for ids in alerts:
        assert re.fullmatch(IP_PORT, ids["srcIp"]) and re.fullmatch(IP_PORT, ids["destIp"])
        assert ids["protocol"] == "tcp/ip"
        assert ids["classification"].isdigit() and ids["priority"] in ("2", "3")
        gid, sid, rev = ids["signature"].split(":")
        assert gid.isdigit() and sid.isdigit() and rev.isdigit()
        assert ids["ruleId"] == f"meraki:intrusion/snort/GID/{gid}/SID/{sid}"
        assert ids["sigSource"] == "" and ids["deviceMac"] == MX_DEVICE_MAC
        assert ids["message"].split(" ")[0] in BENIGN_IDS_CATEGORIES

def test_benign_file_scans_match_real_dashboard_api_shape():
    files = [e for e in _benign() if e["eventType"] == "File Scanned"]
    assert files
    for f in files:
        assert f["disposition"] == "Clean" and f["action"] == "Allowed" and f["canonicalName"] == ""
        assert f["fileType"] in {"PDF", "NEW_OFFICE", "ZIP"}
        assert ":" not in f["srcIp"] and ":" not in f["destIp"]
        assert isinstance(f["destinationPort"], int)

def test_benign_tls_decrypt_alerts_match_real_dashboard_api_shape():
    alerts = [e for e in _benign() if e["eventType"] == "TLS Decrypt Alert"]
    assert alerts
    for tls in alerts:
        assert tls["message"] == "Connection to destination failed to be decrypted"
        assert tls["errorCode"] == 0 and tls["deviceMac"] == MX_DEVICE_MAC
        assert re.fullmatch(IP_PORT, tls["srcIp"]) and tls["destIp"].endswith(":443")
        assert tls["destinationPort"] == 443 and "duckdns.org" not in tls["serverName"]

def test_benign_stream_never_hits_a_meraki_rule_trigger():
    for event in _benign():
        text = " ".join(str(event.get(f, "")) for f in ("message", "uri", "serverName")).lower()
        for category in RULE_IDS_MESSAGES:
            assert category.lower() not in text
        assert "invoice" not in text and "duckdns.org" not in text
        if event["eventType"] == "File Scanned":
            assert event["fileType"] != "MS_EXE"

def test_benign_stream_is_deterministic():
    assert _benign(100) == _benign(100)

def test_inject_ids_alert_burst_scenario_produces_matching_burst():
    identities, devices, leases = generate_inventory(seed=42)
    events = generate_benign_meraki_events(seed=42, identities=identities, devices=devices, count=100, start_time=START_TIME)
    events = inject_ids_alert_burst_scenario(events, seed=42, identities=identities, devices=devices, at_index=50)
    burst = [e for e in events if e.get("_injected_burst")]
    assert len(burst) == 6
    assert len({e["clientMac"] for e in burst}) == 1
    assert all(e["eventType"] == "IDS Alert" for e in burst)

def test_inject_malicious_file_then_alert_scenario_produces_matching_pair():
    identities, devices, leases = generate_inventory(seed=42)
    events = generate_benign_meraki_events(seed=42, identities=identities, devices=devices, count=100, start_time=START_TIME)
    events = inject_malicious_file_then_alert_scenario(events, seed=42, identities=identities, devices=devices, at_index=50)
    file_event, alert_event = events[51:53]
    assert file_event["eventType"] == "File Scanned"
    assert (file_event["disposition"], file_event["action"], file_event["fileType"]) == ("Malicious", "Blocked", "MS_EXE")
    assert "invoice" in file_event["uri"] and "::" in file_event["canonicalName"]
    assert alert_event["eventType"] == "IDS Alert"
    assert alert_event["blocked"] is False and alert_event["message"].startswith("MALWARE-CNC")
    assert file_event["clientMac"] == alert_event["clientMac"]

def test_simulator_security_events_endpoint_pages_like_the_real_api(monkeypatch):
    from fastapi.testclient import TestClient
    import simulator.main
    from simulator.main import app, MERAKI_EVENTS
    monkeypatch.setattr(simulator.main, "SIMULATOR_MODE", "replay")
    client = TestClient(app)
    base = "/sim/meraki/api/v1/organizations/549236/appliance/security/events"

    first = client.get(base, params={"perPage": 3})
    assert first.status_code == 200
    assert first.json() == MERAKI_EVENTS[:3]
    assert 'rel=next' in first.headers["link"] and "startingAfter=3" in first.headers["link"]

    second = client.get(base, params={"perPage": 3, "startingAfter": "3"})
    assert second.json() == MERAKI_EVENTS[3:6]

    last = client.get(base, params={"perPage": 1000, "startingAfter": str(len(MERAKI_EVENTS) - 2)})
    assert last.json() == MERAKI_EVENTS[-2:]
    assert "link" not in last.headers
