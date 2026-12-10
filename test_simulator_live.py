import hashlib
import json
import pytest
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
from simulator.inventory import generate_inventory
from simulator.ad_events import generate_benign_ad_events, generate_benign_password_change_events, generate_benign_group_membership_events
from simulator.defender_events import generate_benign_defender_events, generate_benign_defender_extras
from simulator.meraki_events import generate_benign_meraki_events
from simulator.meraki_syslog import generate_benign_meraki_syslog
from simulator import live
from normalization import normalize_meraki_syslog_line

START = datetime(2026, 1, 1, tzinfo=timezone.utc)
NY = ZoneInfo("America/New_York")
# a Tuesday, 18:00 New York
NOW = datetime(2026, 12, 8, 18, 0, 0, tzinfo=NY).astimezone(timezone.utc)
NOW_MINUTE = int(NOW.timestamp()) // 60
INV = live.live_inventory(42, NOW)

def _hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()

def _minute_of(dt):
    return int(dt.timestamp()) // 60

# replay output is what every e2e replay pins - live mode must not move a byte of it
def test_replay_generators_unchanged():
    identities, devices, leases = generate_inventory(42)
    assert _hash([identities, devices, leases]) == "b1a26ecf1ade46d682c843e8ace4c1aeaf61373a3d668e24af0cb6cec1563730"
    assert _hash(generate_benign_ad_events(42, identities, devices, count=300, start_time=START)) == "e1f81199b4b49f0af7b5ffa33860b436c9caa08f4204e2b36a9f15a28cc15b70"
    assert _hash(generate_benign_password_change_events(42, identities, count=50, start_time=START)) == "d33dc7de81a9daa159c01851f4bb5c8bd94b4cb178f4500ca7dc61c7cf774d57"
    assert _hash(generate_benign_group_membership_events(42, identities, count=50, start_time=START)) == "785f2f0357c0f246837adb1a8f60f3588b404ef6ba2c623bc5c925122ea3f2f7"
    assert _hash(generate_benign_defender_events(42, identities, devices, count=300, start_time=START)) == "4bc6d524f9fdc4281c4ce216f2139b337aaf8871638902d579e940ebf3279134"
    assert _hash(generate_benign_meraki_events(42, identities, devices, count=300, start_time=START)) == "61c71f686bc64923ccfd2978961a729a0627ca0dcba7a1f7d1de1d789bbbfb67"
    assert _hash(generate_benign_meraki_syslog(42, identities, devices, count=300, start_time=START)) == "c92456d66da091a6446b3a8a25cadb2550338cc200f66bfdc404df8c257494d5"

def test_same_minute_same_events():
    for source in live.SOURCES:
        assert live.events_for_minute(source, NOW_MINUTE - 300, INV) == live.events_for_minute(source, NOW_MINUTE - 300, INV)

def test_events_fall_inside_their_minute():
    for source in live.SOURCES:
        for minute in range(NOW_MINUTE - 480, NOW_MINUTE - 420):
            assert all(_minute_of(live.event_time(source, e)) == minute for e in live.events_for_minute(source, minute, INV))

def test_weekday_peak_busier_than_night_and_weekend():
    weekday_10am = _minute_of(datetime(2026, 12, 8, 10, 0, tzinfo=NY))
    weekday_3am = _minute_of(datetime(2026, 12, 8, 3, 0, tzinfo=NY))
    saturday_10am = _minute_of(datetime(2026, 12, 12, 10, 0, tzinfo=NY))
    for source in live.SOURCES:
        assert live.mean_rate(source, weekday_10am) == live.PEAK_RATES[source]
        assert live.mean_rate(source, weekday_3am) < live.PEAK_RATES[source] * 0.05
        assert live.mean_rate(source, saturday_10am) < live.PEAK_RATES[source] * 0.2

def test_paging_across_minute_boundary_is_lossless():
    start = _minute_of(datetime(2026, 12, 8, 10, 0, tzinfo=NY))
    direct = [e for m in range(start, start + 5) for e in live.events_for_minute("meraki_syslog", m, INV)]
    assert len(direct) > 20

    paged, cursor = [], f"{start}:0"
    while len(paged) < len(direct):
        batch, cursor = live.page("meraki_syslog", cursor, 7, NOW, INV)
        assert batch
        paged += batch
    assert paged[:len(direct)] == direct

def test_first_poll_starts_24h_back():
    events, cursor = live.page("defender", None, 1, NOW, INV)
    assert live.event_time("defender", events[0]) >= NOW - timedelta(hours=24)
    assert int(cursor.split(":")[0]) <= NOW_MINUTE - 1440 + 60

def test_stale_cursor_is_clamped_to_24h():
    events, _ = live.page("ad", f"{NOW_MINUTE - 5000}:0", 50, NOW, INV)
    assert events
    assert all(live.event_time("ad", e) >= NOW - timedelta(hours=24) for e in events)

# installs upgraded from replay mode hold plain offsets like "1000" in connector_state
@pytest.mark.parametrize("cursor", ["1000", "0", "abc", "12:x", ""])
def test_non_live_cursor_starts_from_backfill_floor(cursor):
    assert live.page("ad", cursor, 50, NOW, INV) == live.page("ad", None, 50, NOW, INV)

def test_caught_up_cursor_does_not_move_or_repeat():
    cursor = f"{NOW_MINUTE - 30}:0"
    while True:
        batch, cursor = live.page("meraki_syslog", cursor, 500, NOW, INV)
        if not batch:
            break
    again, same = live.page("meraki_syslog", cursor, 500, NOW, INV)
    assert again == [] and same == cursor

def test_no_events_after_now():
    events, _ = live.page("meraki_syslog", f"{NOW_MINUTE - 5}:0", 10000, NOW, INV)
    assert events
    assert all(live.event_time("meraki_syslog", e) <= NOW for e in events)

def test_scenario_hosts_never_repeat_within_a_day():
    _, devices, _ = INV
    first_hour = NOW_MINUTE // 60 - 24 * 7
    used = {}
    for hour in range(first_hour, first_hour + 24 * 7):
        name = live.scenario_for_hour(hour)
        if not name or name == "ad_long_session":
            continue
        host = live.scenario_host(hour, devices)["hostname"]
        assert host != live.long_session_host(devices)["hostname"]
        if host in used:
            assert hour - used[host] >= 24
        used[host] = hour

def test_long_session_at_most_once_a_day():
    first_hour = NOW_MINUTE // 60 - 24 * 14
    hours = [h for h in range(first_hour, first_hour + 24 * 14) if live.scenario_for_hour(h) == "ad_long_session"]
    assert hours
    assert all(b - a >= 24 for a, b in zip(hours, hours[1:]))

def test_every_scenario_gets_scheduled_within_two_weeks():
    first_hour = NOW_MINUTE // 60 - 24 * 14
    names = {live.scenario_for_hour(h) for h in range(first_hour, first_hour + 24 * 14)}
    assert set(live.SCENARIOS) <= names

from fastapi.testclient import TestClient
import simulator.main as sim_main

MERAKI_PATH = "/sim/meraki/api/v1/organizations/549236/appliance/security/events"

def _client(monkeypatch, mode: str):
    monkeypatch.setattr(sim_main, "SIMULATOR_MODE", mode)
    return TestClient(sim_main.app)

def test_live_ad_route_returns_position_cursor(monkeypatch):
    body = _client(monkeypatch, "live").get("/sim/ad/events").json()
    assert ":" in body["next_cursor"]
    assert all(datetime.fromisoformat(e["TimeCreated"]) >= datetime.now(timezone.utc) - timedelta(hours=24, minutes=1) for e in body["events"])

def test_live_cursor_round_trips(monkeypatch):
    client = _client(monkeypatch, "live")
    first = client.get("/sim/meraki/syslog", params={"limit": 5}).json()
    second = client.get("/sim/meraki/syslog", params={"limit": 5, "cursor": first["next_cursor"]}).json()
    assert second["lines"] and not set(first["lines"]) & set(second["lines"])

def test_meraki_live_always_returns_next_link(monkeypatch):
    response = _client(monkeypatch, "live").get(MERAKI_PATH, params={"perPage": 5, "startingAfter": f"{int(datetime.now(timezone.utc).timestamp()) // 60}:0"})
    assert 'rel=next' in response.headers["link"]

def test_live_leases_cover_years_ahead(monkeypatch):
    leases = _client(monkeypatch, "live").get("/sim/ad/inventory").json()["leases"]
    assert all(datetime.fromisoformat(l["expires_at"]) > datetime.now(timezone.utc) + timedelta(days=365) for l in leases)

def test_replay_mode_unchanged(monkeypatch):
    client = _client(monkeypatch, "replay")
    assert client.get("/sim/ad/events").json() == {"events": sim_main.AD_EVENTS[:100], "next_cursor": "100"}
    assert client.get("/sim/ad/inventory").json()["leases"][0]["expires_at"].startswith("2027-01-01")

def test_payload_shapes_match_replay():
    identities, devices, _ = generate_inventory(42)
    busy = _minute_of(datetime(2026, 12, 8, 10, 0, tzinfo=NY))
    ad = next(e for m in range(busy, busy + 60) for e in live.events_for_minute("ad", m, INV) if e["EventID"] == 4624)
    assert set(ad) == set(generate_benign_ad_events(42, identities, devices, 5, START)[0])
    defender = [e for m in range(busy, busy + 30) for e in live.events_for_minute("defender", m, INV)]
    replay = generate_benign_defender_events(42, identities, devices, 1, START) + generate_benign_defender_extras(42, identities, devices, 400, START)
    shapes = {}
    for e in replay:
        shapes.setdefault((e["ActionType"], "PreviousFileName" in e), set(e))
    assert {e["ActionType"] for e in defender} >= {"ProcessCreated", "RegistryValueSet"}
    for e in defender:
        assert set(e) == shapes[(e["ActionType"], "PreviousFileName" in e)]
    for line in live.events_for_minute("meraki_syslog", busy, INV):
        normalize_meraki_syslog_line(line)
