from datetime import datetime, timezone
from normalization import normalize_meraki_syslog_line
from simulator.inventory import generate_inventory, INTERNAL_DNS_IP
from simulator.meraki_syslog import generate_benign_meraki_syslog, inject_lateral_scan_scenario, inject_denied_burst_scenario, inject_beaconing_scenario, inject_known_bad_ip_scenario

START_TIME = datetime(2026, 1, 1, tzinfo=timezone.utc)
RULE_DOMAINS = ("pastebin.com", "duckdns.org", "hidemyass.com", "proxysite.com", "croxyproxy.com")

def _inventory():
    identities, devices, _ = generate_inventory(seed=42)
    return identities, devices

def _benign(count=2000):
    identities, devices = _inventory()
    return generate_benign_meraki_syslog(seed=42, identities=identities, devices=devices, count=count, start_time=START_TIME)

def test_benign_syslog_lines_parse_and_look_like_mx_output():
    for line in _benign():
        assert line.startswith("<134>1 ") and " mx-edge " in line
        normalize_meraki_syslog_line(line)

def test_benign_syslog_is_ordinary_school_traffic():
    parsed = [normalize_meraki_syslog_line(line) for line in _benign()]
    assert {p["event_type"] for p in parsed} == {"firewall", "url"}
    for p in parsed:
        assert p["attributes"]["dport"] in (53, 80, 123, 443)
        if p["attributes"]["dport"] == 53:
            assert p["dst_ip"] == INTERNAL_DNS_IP
        if p["event_type"] == "url":
            assert not any(domain in p["attributes"]["domain"] for domain in RULE_DOMAINS)
    denied = [p for p in parsed if p["outcome"] == "denied"]
    assert 0 < len(denied) <= 0.03 * len(parsed)

def test_benign_syslog_is_deterministic():
    assert _benign(200) == _benign(200)

def test_benign_syslog_lines_are_in_time_order():
    times = [normalize_meraki_syslog_line(line)["event_time"] for line in _benign(500)]
    assert times == sorted(times)

def _injected(lines_before, lines_after):
    return [line for line in lines_after if line not in set(lines_before)]

def test_inject_lateral_scan_scenario_hits_internal_admin_ports_from_one_host():
    identities, devices = _inventory()
    lines = _benign(300)
    injected = [normalize_meraki_syslog_line(l) for l in _injected(lines, inject_lateral_scan_scenario(lines, 42, identities, devices, at_index=100))]
    assert len(injected) == 12
    assert len({p["src_ip"] for p in injected}) == 1
    assert all(p["attributes"]["dst_internal"] and p["attributes"]["dport"] in (22, 139, 445, 3389) for p in injected)

def test_inject_denied_burst_scenario_is_denied_from_one_host():
    identities, devices = _inventory()
    lines = _benign(300)
    injected = [normalize_meraki_syslog_line(l) for l in _injected(lines, inject_denied_burst_scenario(lines, 42, identities, devices, at_index=100))]
    assert len(injected) == 10
    assert len({p["src_ip"] for p in injected}) == 1 and all(p["outcome"] == "denied" for p in injected)

def test_inject_beaconing_scenario_requests_a_duckdns_host_repeatedly():
    identities, devices = _inventory()
    lines = _benign(300)
    injected = [normalize_meraki_syslog_line(l) for l in _injected(lines, inject_beaconing_scenario(lines, 42, identities, devices, at_index=100))]
    assert len(injected) == 8
    assert all(p["event_type"] == "url" and p["attributes"]["domain"].endswith("duckdns.org") for p in injected)

def test_inject_known_bad_ip_scenario_connects_to_the_given_ip():
    identities, devices = _inventory()
    lines = _benign(300)
    injected = [normalize_meraki_syslog_line(l) for l in _injected(lines, inject_known_bad_ip_scenario(lines, 42, identities, devices, at_index=100, bad_ip="198.51.100.77"))]
    assert len(injected) == 1 and injected[0]["dst_ip"] == "198.51.100.77" and injected[0]["outcome"] == "allowed"

def test_injectors_use_different_hosts():
    identities, devices = _inventory()
    lines = _benign(300)
    hosts = set()
    for inject in (inject_lateral_scan_scenario, inject_denied_burst_scenario, inject_beaconing_scenario):
        hosts.add(normalize_meraki_syslog_line(_injected(lines, inject(lines, 42, identities, devices, at_index=100))[0])["src_ip"])
    hosts.add(normalize_meraki_syslog_line(_injected(lines, inject_known_bad_ip_scenario(lines, 42, identities, devices, at_index=100, bad_ip="198.51.100.77"))[0])["src_ip"])
    assert len(hosts) == 4

def test_simulator_syslog_endpoint_pages_lines(monkeypatch):
    from fastapi.testclient import TestClient
    import simulator.main
    from simulator.main import app, MERAKI_SYSLOG_LINES
    monkeypatch.setattr(simulator.main, "SIMULATOR_MODE", "replay")
    client = TestClient(app)
    first = client.get("/sim/meraki/syslog", params={"limit": 5}).json()
    assert first == {"lines": MERAKI_SYSLOG_LINES[:5], "next_cursor": "5"}
    last = client.get("/sim/meraki/syslog", params={"cursor": str(len(MERAKI_SYSLOG_LINES) - 1)}).json()
    assert last == {"lines": MERAKI_SYSLOG_LINES[-1:], "next_cursor": None}

def test_load_known_bad_ip_picks_a_feed_ip(clean_db):
    from database import upsert_indicator
    from simulator.meraki_syslog import load_known_bad_ip
    for ip in ("198.51.100.7", "198.51.100.8"):
        upsert_indicator("ipv4", ip, datetime(2026, 1, 1, tzinfo=timezone.utc))
    picked = load_known_bad_ip(42)
    assert picked in ("198.51.100.7", "198.51.100.8")
    assert load_known_bad_ip(42) == picked

def test_load_known_bad_ip_falls_back_with_no_feed_ips(clean_db):
    from simulator.meraki_syslog import load_known_bad_ip, FALLBACK_BAD_IP
    assert load_known_bad_ip(42) == FALLBACK_BAD_IP

def test_load_known_bad_ip_falls_back_when_database_is_unreachable():
    from simulator.meraki_syslog import load_known_bad_ip, FALLBACK_BAD_IP
    assert load_known_bad_ip(42, database_url="postgresql+psycopg://tip:nope@127.0.0.1:1/tip") == FALLBACK_BAD_IP
