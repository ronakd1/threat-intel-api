import copy
import math
import random
import re
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from zoneinfo import ZoneInfo
from simulator.config import SIMULATOR_SEED, SIMULATOR_TZ
from simulator.inventory import generate_inventory
from simulator import ad_events, defender_events, meraki_events, meraki_syslog
from simulator.cross_source import build_failed_login_event, build_ids_alert_event, build_defender_process_event, build_tls_decrypt_alert_event

SOURCES = ("ad", "defender", "meraki", "meraki_syslog")

# activities a minute at weekday peak. the ceiling is the count_threshold rules, not throughput: with 20
# identities and 27 hosts anything much denser trips AUTH-007, DEFEND-013 or MERAKI-015 on benign noise alone
PEAK_RATES = {"ad": 1.0, "defender": 1.5, "meraki": 0.5, "meraki_syslog": 20.0}

BACKFILL_MINUTES = 1440
AD_SESSION_MAX_MINUTES = 240
QUIET_MARGIN_MINUTES = 60
SCENARIO_PROBABILITY = 0.6
LONG_SESSION_HOUR = 9
LONG_SESSION_MINUTES = 600

# rules each scenario trips on its own, copied from the replays in test_soc_e2e / test_simulator_live
SCENARIOS = {
    "ad_failed_login_burst": {"sources": ("ad",), "rules": {"AUTH-001", "AUTH-002"}, "span": 2},
    "ad_mass_password_reset": {"sources": ("ad",), "rules": {"CRED-001"}, "span": 15},
    "ad_privilege_escalation": {"sources": ("ad",), "rules": {"PRIV-001"}, "span": 1},
    "ad_long_session": {"sources": ("ad",), "rules": {"SESSION-001"}, "span": LONG_SESSION_MINUTES},
    "defender_lolbin_persistence": {"sources": ("defender",), "rules": {"DEFEND-005", "DEFEND-009", "DEFEND-014"}, "span": 1},
    "defender_shadow_copy_admin": {"sources": ("defender",), "rules": {"DEFEND-010", "DEFEND-011", "DEFEND-015"}, "span": 1},
    "meraki_ids_alert_burst": {"sources": ("meraki",), "rules": {"MERAKI-006"}, "span": 2},
    "meraki_malicious_file_alert": {"sources": ("meraki",), "rules": {"MERAKI-001", "MERAKI-004", "MERAKI-009", "MERAKI-010", "MERAKI-011", "MERAKI-012"}, "span": 1},
    "syslog_lateral_scan": {"sources": ("meraki_syslog",), "rules": {"MERAKI-017"}, "span": 3},
    "syslog_denied_burst": {"sources": ("meraki_syslog",), "rules": {"MERAKI-016"}, "span": 6},
    "syslog_beaconing": {"sources": ("meraki_syslog",), "rules": {"MERAKI-025"}, "span": 12},
    "syslog_known_bad_ip": {"sources": ("meraki_syslog",), "rules": {"MERAKI-022"}, "span": 1},
    "xsrc_ad_meraki": {"sources": ("ad", "meraki"), "rules": {"AUTH-001", "XSRC-001"}, "span": 3},
    "xsrc_defender_c2": {"sources": ("defender", "meraki"), "rules": {"DEFEND-005", "MERAKI-001", "XSRC-002"}, "span": 3},
    "xsrc_meraki_dropper": {"sources": ("meraki", "defender"), "rules": {"MERAKI-009", "MERAKI-011", "DEFEND-008", "XSRC-003"}, "span": 4},
    "ad_lockout_burst": {"sources": ("ad",), "rules": {"AUTH-017", "AUTH-018"}, "span": 6},
    "ad_student_rdp_server": {"sources": ("ad",), "rules": {"AUTH-019"}, "span": 1},
    "ad_student_dc_logon": {"sources": ("ad",), "rules": {"AUTH-020"}, "span": 1},
    "ad_kerberoasting": {"sources": ("ad",), "rules": {"KERB-002"}, "span": 3},
    "ad_overpass_the_hash": {"sources": ("ad",), "rules": {"KERB-001"}, "span": 1},
    "ad_asrep_roast": {"sources": ("ad",), "rules": {"KERB-003"}, "span": 1},
    "ad_admin_add_log_cleared": {"sources": ("ad",), "rules": {"PRIV-002", "AUDIT-001", "AUDIT-002"}, "span": 3},
    "ad_universal_admin_add": {"sources": ("ad",), "rules": {"PRIV-003"}, "span": 1},
    "ad_account_creation_burst": {"sources": ("ad",), "rules": {"ACCT-001"}, "span": 5},
    "ad_backdoor_account": {"sources": ("ad",), "rules": {"AUTH-001", "AUTH-002", "ACCT-002"}, "span": 2},
    "defender_run_key": {"sources": ("defender",), "rules": {"DEFEND-016"}, "span": 1},
    "defender_av_disabled": {"sources": ("defender",), "rules": {"DEFEND-017"}, "span": 1},
    "defender_startup_drop": {"sources": ("defender",), "rules": {"DEFEND-018"}, "span": 1},
    "defender_ransomware": {"sources": ("defender",), "rules": {"DEFEND-019", "DEFEND-020", "DEFEND-028"}, "span": 3},
    "defender_lsass_comsvcs": {"sources": ("defender",), "rules": {"DEFEND-021"}, "span": 1},
    "defender_lsass_procdump": {"sources": ("defender",), "rules": {"DEFEND-022"}, "span": 1},
    "defender_log_wipe": {"sources": ("defender",), "rules": {"DEFEND-023", "DEFEND-024"}, "span": 1},
    "defender_ps_public": {"sources": ("defender",), "rules": {"DEFEND-025"}, "span": 1},
    "defender_bad_port": {"sources": ("defender",), "rules": {"DEFEND-026"}, "span": 1},
    "defender_encoded_ps_run_key": {"sources": ("defender",), "rules": {"DEFEND-005", "DEFEND-016", "DEFEND-027"}, "span": 1},
    "xsrc_kerberoast_lsass": {"sources": ("ad", "defender"), "rules": {"KERB-002", "DEFEND-021", "XSRC-006"}, "span": 5},
    "xsrc_run_key_ddns": {"sources": ("defender", "meraki_syslog"), "rules": {"DEFEND-016", "XSRC-008"}, "span": 5},
    "xsrc_lsass_exfil": {"sources": ("defender", "meraki_syslog"), "rules": {"DEFEND-021", "XSRC-009", "MERAKI-030"}, "span": 5},
    "meraki_cryptominer_ids": {"sources": ("meraki",), "rules": {"MERAKI-026"}, "span": 1},
    "meraki_lnk_download": {"sources": ("meraki",), "rules": {"MERAKI-031"}, "span": 1},
    "meraki_tor_after_malware": {"sources": ("meraki", "meraki_syslog"), "rules": {"MERAKI-009", "MERAKI-027", "MERAKI-032"}, "span": 5},
    "syslog_tor_site": {"sources": ("meraki_syslog",), "rules": {"MERAKI-027"}, "span": 1},
    "syslog_mining_pool": {"sources": ("meraki_syslog",), "rules": {"MERAKI-028"}, "span": 1},
    "syslog_outbound_ssh": {"sources": ("meraki_syslog",), "rules": {"MERAKI-029"}, "span": 1},
    "syslog_file_sharing": {"sources": ("meraki_syslog",), "rules": {"MERAKI-030"}, "span": 1},
    "xsrc_three_source": {"sources": ("ad", "defender", "meraki"), "rules": {"AUTH-001", "AUTH-002", "DEFEND-005", "XSRC-004", "MERAKI-013", "XSRC-005"}, "span": 12},
}
ROTATING_SCENARIOS = sorted(name for name in SCENARIOS if name != "ad_long_session")

def live_inventory(seed: int, now):
    return generate_inventory(seed, now - timedelta(days=365), now + timedelta(days=3650))

def event_time(source: str, event):
    if source == "ad":
        return datetime.fromisoformat(event["TimeCreated"])
    if source == "defender":
        return datetime.fromisoformat(event["Timestamp"])
    if source == "meraki":
        return datetime.fromisoformat(event["ts"])
    return meraki_syslog.line_time(event)

def _minute_of(time) -> int:
    return int(time.timestamp()) // 60

def mean_rate(source: str, minute: int) -> float:
    local = datetime.fromtimestamp(minute * 60, ZoneInfo(SIMULATOR_TZ))
    peak = PEAK_RATES[source]
    if local.weekday() >= 5:
        return peak * 0.1
    if 7 <= local.hour < 16:
        return peak
    if 16 <= local.hour < 22:
        return peak * 0.25
    return peak * 0.03

def _poisson(rng: random.Random, mean: float) -> int:
    limit, count, product = math.exp(-mean), 0, rng.random()
    while product > limit:
        count += 1
        product *= rng.random()
    return count

# a known-bad feed IP for MERAKI-022; None (scenario emits nothing) when the TIP db has no IP indicators
@lru_cache(maxsize=1)
def known_bad_ip():
    ip = meraki_syslog.load_known_bad_ip(SIMULATOR_SEED)
    return None if ip == meraki_syslog.FALLBACK_BAD_IP else ip

# inventories are plain lists; cache entries key on a fingerprint so the lru caches below stay hashable
_INVENTORIES = {}

def _inventory_key(inventory) -> tuple:
    identities, devices, _ = inventory
    key = tuple(i["username"] for i in identities) + tuple((d["hostname"], d["ip"]) for d in devices)
    _INVENTORIES.setdefault(key, inventory)
    return key

def _workstations(devices: list[dict]) -> list[dict]:
    return [d for d in devices if d["device_type"] == "workstation"]

# the long session owns one workstation outright, so the 10-hour window never collides with a rotation scenario
def long_session_host(devices: list[dict]) -> dict:
    return _workstations(devices)[-1]

# inventory order, not hostname order: workstations i and i+20 share an owner, and this keeps them >= 4 hours apart
def scenario_host(hour: int, devices: list[dict]) -> dict:
    rotation = _workstations(devices)[:-1]
    return rotation[hour % len(rotation)]

def scenario_for_hour(hour: int):
    rng = random.Random(f"{SIMULATOR_SEED}:scenario:{hour}")
    if rng.random() >= SCENARIO_PROBABILITY:
        return None
    if hour % 24 == LONG_SESSION_HOUR:
        return "ad_long_session"
    return rng.choice(ROTATING_SCENARIOS)

@lru_cache(maxsize=4096)
def _scenario_plan(key: tuple, hour: int):
    name = scenario_for_hour(hour)
    if not name:
        return None
    identities, devices, _ = _INVENTORIES[key]
    host = long_session_host(devices) if name == "ad_long_session" else scenario_host(hour, devices)
    owner = next(i for i in identities if i["external_id"] == host["primary_identity_id"])
    # the second identity in a reset/escalation is the admin doing it
    admin = identities[(identities.index(owner) + 10) % len(identities)]
    quiet_identities = {owner["username"], admin["username"]} if name in ("ad_mass_password_reset", "ad_privilege_escalation", "ad_universal_admin_add") else {owner["username"]}
    owners_by_username = {i["username"]: i["external_id"] for i in identities}
    quiet_owner_ids = {owners_by_username[u] for u in quiet_identities}
    quiet_hosts = {host["hostname"]} | {d["hostname"] for d in devices if d.get("primary_identity_id") in quiet_owner_ids}

    rng = random.Random(f"{SIMULATOR_SEED}:scenario-start:{hour}")
    start = datetime.fromtimestamp(hour * 3600 + rng.randint(5 * 60, 40 * 60), timezone.utc)
    start_minute = _minute_of(start)
    return {
        "name": name, "hour": hour, "host": host, "owner": owner, "admin": admin, "start": start,
        "quiet_identities": quiet_identities, "quiet_hosts": quiet_hosts,
        "quiet_from": start_minute - QUIET_MARGIN_MINUTES, "quiet_to": start_minute + SCENARIOS[name]["span"] + QUIET_MARGIN_MINUTES,
    }

def _anchor(source: str, time):
    if source == "ad":
        return {"TimeCreated": time.isoformat()}
    if source == "meraki":
        return {"ts": meraki_events._meraki_ts(time)}
    return f"<134>1 {meraki_syslog._syslog_ts(time)} {meraki_syslog.MX_HOSTNAME} firewall anchor"

def _build_scenario(plan: dict, devices: list[dict], bad_ip) -> dict:
    name, host, owner, admin, start, hour = plan["name"], plan["host"], plan["owner"], plan["admin"], plan["start"], plan["hour"]
    seed = SIMULATOR_SEED * 1_000_003 + hour
    rng = random.Random(seed)
    report_id = 9_000_000_000 + hour * 1000
    syslog_devices = [host] + [d for d in devices if d["device_type"] in ("server", "domain_controller")]

    if name == "ad_failed_login_burst":
        return {"ad": ad_events.inject_failed_login_burst_scenario([_anchor("ad", start)], seed, [owner], [host], 0)[1:]}
    if name == "ad_mass_password_reset":
        events = [ad_events._build_password_change_event(4724, start + timedelta(minutes=i * rng.randint(1, 5)), admin, owner) for i in range(2)]
        return {"ad": events}
    if name == "ad_privilege_escalation":
        return {"ad": [ad_events._build_group_membership_event(start, admin, owner, ad_events.SENSITIVE_GROUPS[0])]}
    if name == "ad_long_session":
        return {"ad": ad_events.inject_long_session_scenario([_anchor("ad", start)], seed, [owner], [host], 0, LONG_SESSION_MINUTES)[1:]}
    if name in ("defender_lolbin_persistence", "defender_shadow_copy_admin"):
        anchor = defender_events._build_defender_event(report_id, start, owner, host, "chrome.exe", "explorer.exe")
        inject = defender_events.inject_lolbin_then_persistence_scenario if name == "defender_lolbin_persistence" else defender_events.inject_shadow_copy_then_admin_scenario
        return {"defender": inject([anchor], seed, [owner], [host], 0)[1:]}
    if name == "meraki_ids_alert_burst":
        return {"meraki": meraki_events.inject_ids_alert_burst_scenario([_anchor("meraki", start)], seed, [owner], [host], 0)[1:]}
    if name == "meraki_malicious_file_alert":
        return {"meraki": meraki_events.inject_malicious_file_then_alert_scenario([_anchor("meraki", start)], seed, [owner], [host], 0)[1:]}
    if name == "syslog_lateral_scan":
        return {"meraki_syslog": meraki_syslog.inject_lateral_scan_scenario([_anchor("meraki_syslog", start)], seed, [owner], syslog_devices, 0)[1:]}
    if name == "syslog_denied_burst":
        return {"meraki_syslog": meraki_syslog.inject_denied_burst_scenario([_anchor("meraki_syslog", start)], seed, [owner], syslog_devices, 0)[1:]}
    if name == "syslog_beaconing":
        return {"meraki_syslog": meraki_syslog.inject_beaconing_scenario([_anchor("meraki_syslog", start)], seed, [owner], syslog_devices, 0)[1:]}
    if name == "syslog_known_bad_ip":
        if not bad_ip:
            return {}
        return {"meraki_syslog": meraki_syslog.inject_known_bad_ip_scenario([_anchor("meraki_syslog", start)], seed, [owner], syslog_devices, 0, bad_ip)[1:]}
    if name == "ad_lockout_burst":
        return {"ad": ad_events.scenario_lockout_burst(start, owner, host)}
    if name == "ad_student_rdp_server":
        return {"ad": ad_events.scenario_student_rdp_server(start, owner, host, next(d["hostname"] for d in devices if d["device_type"] == "server"))}
    if name == "ad_student_dc_logon":
        return {"ad": ad_events.scenario_student_dc_logon(start, owner, host)}
    if name == "ad_kerberoasting":
        return {"ad": ad_events.scenario_kerberoasting(start, owner, host, devices)}
    if name == "ad_overpass_the_hash":
        return {"ad": ad_events.scenario_overpass_the_hash(start, owner, host)}
    if name == "ad_asrep_roast":
        return {"ad": ad_events.scenario_asrep_roast(start, owner, host)}
    if name == "ad_admin_add_log_cleared":
        return {"ad": ad_events.scenario_admin_add_log_cleared(start, owner, host)}
    if name == "ad_universal_admin_add":
        return {"ad": ad_events.scenario_universal_admin_add(start, owner, admin)}
    if name == "ad_account_creation_burst":
        return {"ad": ad_events.scenario_account_creation_burst(start, owner)}
    if name == "ad_backdoor_account":
        return {"ad": ad_events.scenario_backdoor_account(start, owner, host)}
    defender_scenarios = {
        "defender_run_key": defender_events.scenario_run_key, "defender_av_disabled": defender_events.scenario_defender_disabled,
        "defender_startup_drop": defender_events.scenario_startup_drop, "defender_ransomware": defender_events.scenario_ransomware,
        "defender_lsass_comsvcs": defender_events.scenario_lsass_comsvcs, "defender_lsass_procdump": defender_events.scenario_procdump_lsass,
        "defender_log_wipe": defender_events.scenario_log_wipe, "defender_ps_public": defender_events.scenario_powershell_public,
        "defender_bad_port": defender_events.scenario_bad_port, "defender_encoded_ps_run_key": defender_events.scenario_encoded_ps_run_key,
    }
    if name in defender_scenarios:
        return {"defender": defender_scenarios[name](start, owner, host, report_id + 10)}
    if name == "meraki_cryptominer_ids":
        return {"meraki": meraki_events.scenario_cryptominer_ids(start, host)}
    if name == "meraki_lnk_download":
        return {"meraki": meraki_events.scenario_lnk_download(start, host)}
    if name == "meraki_tor_after_malware":
        return {"meraki": meraki_events.scenario_malicious_document(start, host), "meraki_syslog": meraki_syslog.scenario_tor_site(start + timedelta(minutes=4), host)}
    syslog_scenarios = {"syslog_tor_site": meraki_syslog.scenario_tor_site, "syslog_mining_pool": meraki_syslog.scenario_mining_pool,
                        "syslog_outbound_ssh": meraki_syslog.scenario_outbound_ssh, "syslog_file_sharing": meraki_syslog.scenario_file_sharing}
    if name in syslog_scenarios:
        return {"meraki_syslog": syslog_scenarios[name](start, host)}
    if name == "xsrc_kerberoast_lsass":
        return {"ad": ad_events.scenario_kerberoasting(start, owner, host, devices),
                "defender": defender_events.scenario_lsass_comsvcs(start + timedelta(minutes=4), owner, host, report_id + 10)}
    if name == "xsrc_run_key_ddns":
        return {"defender": defender_events.scenario_run_key(start, owner, host, report_id + 10),
                "meraki_syslog": [meraki_syslog.build_url_line(rng, start + timedelta(minutes=4), host, "198.51.100.40", "http://upd.duckdns.org/c")]}
    if name == "xsrc_lsass_exfil":
        return {"defender": defender_events.scenario_lsass_comsvcs(start, owner, host, report_id + 10),
                "meraki_syslog": [meraki_syslog.build_url_line(rng, start + timedelta(minutes=4), host, "31.216.145.5", "https://mega.nz/file/upload")]}
    if name == "xsrc_ad_meraki":
        # priority "2" so the alert only fires as the sequence, not MERAKI-004 on its own
        return {
            "ad": [build_failed_login_event(owner, host, start + timedelta(seconds=i)) for i in range(5)],
            "meraki": [build_ids_alert_event(host, start + timedelta(minutes=2), blocked=False, priority="2", sid=1411)],
        }
    if name == "xsrc_defender_c2":
        return {
            "defender": [build_defender_process_event(host, owner, start, "powershell.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                                                      "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA", report_id + 1)],
            "meraki": [meraki_events.build_ids_alert_event(rng, start + timedelta(minutes=2), host, meraki_events.RULE_IDS_MESSAGES["MALWARE-CNC"], "1", True, "198.51.100.23")],
        }
    if name == "xsrc_three_source":
        failures = [build_failed_login_event(owner, host, start + timedelta(seconds=i)) for i in range(5)]
        success = copy.deepcopy(failures[-1])
        success["EventID"] = 4624
        success["TimeCreated"] = (start + timedelta(seconds=30)).isoformat()
        success["EventData"]["Status"] = success["EventData"]["SubStatus"] = "0x0"
        return {
            "ad": failures + [success],
            "defender": [build_defender_process_event(host, owner, start + timedelta(minutes=5), "powershell.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                                                      "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA", report_id + 3)],
            "meraki": [build_tls_decrypt_alert_event(host, start + timedelta(minutes=10), 51515, server_name="c2-relay.duckdns.org", nbar_application="unknown")],
        }
    return {
        "meraki": [meraki_events.build_file_scanned_event(rng, start, host, "MS_EXE", "http://cdn-dl.example.net/payload/update.exe", "Malicious", "Blocked", "W32.Agent.Trojan::1201", "198.51.100.23")],
        "defender": [build_defender_process_event(host, owner, start + timedelta(minutes=3), "update.exe",
                                                  f"C:\\Users\\{host['primary_identity_id']}\\AppData\\Local\\Temp\\update.exe", "update.exe /silent", report_id + 2)],
    }

@lru_cache(maxsize=4096)
def _scenario_events(key: tuple, hour: int, bad_ip) -> dict:
    plan = _scenario_plan(key, hour)
    if not plan:
        return {}
    return _build_scenario(plan, _INVENTORIES[key][1], bad_ip)

def scenario_events(hour: int, inventory) -> dict:
    return _scenario_events(_inventory_key(inventory), hour, known_bad_ip())

def scenario_plan(hour: int, inventory):
    return _scenario_plan(_inventory_key(inventory), hour)

def _quiet(key: tuple, minute: int):
    hosts, usernames = set(), set()
    first_hour = minute // 60 - LONG_SESSION_MINUTES // 60 - 2
    for hour in range(first_hour, minute // 60 + 2):
        plan = _scenario_plan(key, hour)
        if plan and plan["quiet_from"] <= minute <= plan["quiet_to"]:
            hosts |= plan["quiet_hosts"]
            usernames |= plan["quiet_identities"]
    return hosts, usernames

def _benign_ad(rng, time, identities, devices) -> list:
    roll = rng.random()
    if roll < 0.006:
        target = rng.choice(identities)
        if rng.random() < 0.7 or len(identities) < 2:
            return [ad_events._build_password_change_event(4723, time, target, target)]
        return [ad_events._build_password_change_event(4724, time, rng.choice([i for i in identities if i != target]), target)]
    if roll < 0.01 and len(identities) > 1:
        subject = rng.choice(identities)
        return [ad_events._build_group_membership_event(time, subject, rng.choice([i for i in identities if i != subject]), ad_events.NON_SENSITIVE_GROUP)]
    if roll < 0.06:
        return ad_events.benign_extra_event(rng, time, identities, devices)

    identity = rng.choice(identities)
    device = rng.choice(devices)
    logon_type = rng.choice(ad_events.LOGON_TYPES)
    source_ip = f"10.0.{rng.randint(1, 20)}.{rng.randint(2, 254)}"
    source_port = rng.randint(49152, 65535)
    events = []
    for _ in range(rng.choices([0, 1, 2], weights=[80, 15, 5])[0]):
        events.append(ad_events._build_event(4625, time, identity, device, logon_type, source_ip, source_port))
        time += timedelta(seconds=rng.randint(2, 20))
    target_logon_id = f"0x{rng.randint(0x10000, 0xffffff):x}"
    events.append(ad_events._build_event(4624, time, identity, device, logon_type, source_ip, source_port, target_logon_id=target_logon_id))
    if rng.random() < 0.85:
        events.append(ad_events._build_logoff_event(time + timedelta(minutes=rng.randint(5, AD_SESSION_MAX_MINUTES)), identity, device, target_logon_id))
    return events

# events for activities that *start* in this minute; an AD session's logoff can land hours later
@lru_cache(maxsize=20000)
def _activities(key: tuple, source: str, minute: int) -> tuple:
    identities, devices, _ = _INVENTORIES[key]
    rng = random.Random(f"{SIMULATOR_SEED}:{source}:{minute}")
    count = _poisson(rng, mean_rate(source, minute))
    if not count:
        return ()

    quiet_hosts, quiet_usernames = _quiet(key, minute)
    people = [i for i in identities if i["username"] not in quiet_usernames]
    machines = [d for d in devices if d["device_type"] in ("workstation", "server") and d["hostname"] not in quiet_hosts]

    events = []
    for index in range(count):
        time = datetime.fromtimestamp(minute * 60 + rng.random() * 59.999, timezone.utc)
        if source == "ad":
            events += _benign_ad(rng, time, people, machines)
        elif source == "defender" and rng.random() < 0.4:
            events.append(defender_events.benign_extra_event(rng, minute * 100 + 50 + index, time, people, machines))
        elif source == "defender":
            file_name = rng.choice(defender_events.BENIGN_FILENAMES)
            initiating = rng.choice(defender_events.NON_OFFICE_INITIATORS) if file_name in ("cmd.exe", "powershell.exe") else "explorer.exe"
            events.append(defender_events._build_defender_event(minute * 100 + index, time, rng.choice(people), rng.choice(machines), file_name, initiating))
        elif source == "meraki":
            device = rng.choice(machines)
            roll = rng.random()
            if roll < 0.45:
                events.append(meraki_events._build_benign_ids_alert_event(rng, time, device))
            elif roll < 0.85:
                events.append(meraki_events._build_benign_file_scanned_event(rng, time, device))
            else:
                events.append(meraki_events._build_benign_tls_decrypt_alert_event(rng, time, device))
        else:
            events.append(meraki_syslog._benign_line(rng, time, rng.choice(machines)))
    return tuple(events)

def events_for_minute(source: str, minute: int, inventory) -> list:
    key = _inventory_key(inventory)
    lookback = AD_SESSION_MAX_MINUTES + 1 if source == "ad" else 0
    events = [e for start in range(minute - lookback, minute + 1) for e in _activities(key, source, start) if _minute_of(event_time(source, e)) == minute]

    bad_ip = known_bad_ip()
    for hour in range(minute // 60 - LONG_SESSION_MINUTES // 60 - 1, minute // 60 + 1):
        events += [e for e in _scenario_events(key, hour, bad_ip).get(source, []) if _minute_of(event_time(source, e)) == minute]

    return sorted(events, key=lambda e: event_time(source, e))

LIVE_CURSOR = re.compile(r"\d+:\d+")

# cursor is "<epoch minute>:<index into that minute's events>"; never None, so a caught-up connector keeps its place
def page(source: str, cursor, limit: int, now, inventory) -> tuple[list, str]:
    now_minute = _minute_of(now)
    floor_minute = now_minute - BACKFILL_MINUTES
    # anything else (a replay-mode offset like "1000" left in connector_state) restarts from the backfill floor
    minute, index = (int(part) for part in cursor.split(":")) if cursor and LIVE_CURSOR.fullmatch(cursor) else (floor_minute, 0)
    if minute < floor_minute:
        minute, index = floor_minute, 0

    batch = []
    while minute <= now_minute and len(batch) < limit:
        events = events_for_minute(source, minute, inventory)
        available = len(events) if minute < now_minute else sum(1 for e in events if event_time(source, e) <= now)
        take = events[index:min(available, index + limit - len(batch))]
        batch += take
        index += len(take)
        if index < available or minute == now_minute:
            break
        minute, index = minute + 1, 0
    return batch, f"{minute}:{index}"
