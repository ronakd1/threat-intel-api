import copy
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "ad_brute_force_otrf.json"

DOMAIN = "CORP"
LOGON_TYPES = [2, 3, 10]

def _sid_for(external_id: str) -> str:
    n = int(external_id.rsplit("-", 1)[1])
    return f"S-1-5-21-111111111-222222222-333333333-{1000 + n}"

def _build_event(event_id: int, time, identity: dict, device: dict, logon_type: int, source_ip: str, source_port: int, target_logon_id: str | None = None) -> dict:
    is_success = event_id == 4624
    event_data = {
        "TargetUserSid": _sid_for(identity["external_id"]),
        "TargetUserName": identity["username"],
        "TargetDomainName": DOMAIN,
        "SubjectUserSid": "S-1-0-0",
        "SubjectLogonId": "0x0",
        "Status": "0x0" if is_success else "0xC000006D",
        "SubStatus": "0x0" if is_success else "0xC000006A",
        "FailureReason": "%%2313",
        "LogonType": logon_type,
        "LogonProcessName": "NtLmSsp ",
        "AuthenticationPackageName": "NTLM",
        "WorkstationName": device["hostname"],
        "IpAddress": source_ip,
        "IpPort": source_port,
    }
    if target_logon_id is not None:
        event_data["TargetLogonId"] = target_logon_id

    return {
        "EventID": event_id,
        "TimeCreated": time.isoformat(),
        "Computer": f"{device['hostname']}.{DOMAIN.lower()}.local",
        "Channel": "Security",
        "EventData": event_data,
    }

def _build_logoff_event(time, identity: dict, device: dict, target_logon_id: str) -> dict:
    return {
        "EventID": 4634,
        "TimeCreated": time.isoformat(),
        "Computer": f"{device['hostname']}.{DOMAIN.lower()}.local",
        "Channel": "Security",
        "EventData": {
            "TargetUserSid": _sid_for(identity["external_id"]),
            "TargetUserName": identity["username"],
            "TargetDomainName": DOMAIN,
            "TargetLogonId": target_logon_id,
        },
    }

def generate_benign_ad_events(seed: int, identities: list[dict], devices: list[dict], count: int, start_time) -> list[dict]:
    rng = random.Random(seed)
    loginable_devices = [d for d in devices if d["device_type"] in ("workstation", "server")]

    events = []
    current_time = start_time
    for _ in range(count):
        gap = timedelta(minutes=rng.randint(1, 20)) if rng.random() < 0.85 else timedelta(hours=rng.randint(1, 10))
        current_time += gap

        identity = rng.choice(identities)
        device = rng.choice(loginable_devices)
        logon_type = rng.choice(LOGON_TYPES)
        source_ip = f"10.0.{rng.randint(1, 20)}.{rng.randint(2, 254)}"
        source_port = rng.randint(49152, 65535)

        failures = rng.choices([0, 1, 2], weights=[80, 15, 5])[0]
        for _ in range(failures):
            events.append(_build_event(4625, current_time, identity, device, logon_type, source_ip, source_port))
            current_time += timedelta(seconds=rng.randint(2, 20))

        target_logon_id = f"0x{rng.randint(0x10000, 0xffffff):x}"
        events.append(_build_event(4624, current_time, identity, device, logon_type, source_ip, source_port, target_logon_id=target_logon_id))

        if rng.random() < 0.85:
            current_time += timedelta(minutes=rng.randint(5, 480))
            events.append(_build_logoff_event(current_time, identity, device, target_logon_id))

    return events

def _load_failure_template() -> dict:
    with open(FIXTURE_PATH) as f:
        return json.load(f)["failure_template"]

def inject_failed_login_burst_scenario(events: list[dict], seed: int, identities: list[dict], devices: list[dict], at_index: int) -> list[dict]:
    rng = random.Random(seed)
    template = _load_failure_template()

    identity = rng.choice(identities)
    device = rng.choice([d for d in devices if d["device_type"] in ("workstation", "server")])
    source_ip = f"203.0.113.{rng.randint(2, 254)}"

    current_time = datetime.fromisoformat(events[at_index]["TimeCreated"]) + timedelta(seconds=5)

    failures = []
    for _ in range(5):
        event = copy.deepcopy(template)
        event["TimeCreated"] = current_time.isoformat()
        event["Computer"] = f"{device['hostname']}.corp.local"
        event["EventData"]["TargetUserSid"] = _sid_for(identity["external_id"])
        event["EventData"]["TargetUserName"] = identity["username"]
        event["EventData"]["TargetDomainName"] = DOMAIN
        event["EventData"]["WorkstationName"] = device["hostname"]
        event["EventData"]["IpAddress"] = source_ip
        event["EventData"]["IpPort"] = rng.randint(49152, 65535)
        failures.append(event)
        current_time += timedelta(seconds=rng.randint(2, 15))

    success = copy.deepcopy(failures[-1])
    success["EventID"] = 4624
    success["TimeCreated"] = current_time.isoformat()
    success["EventData"]["Status"] = "0x0"
    success["EventData"]["SubStatus"] = "0x0"
    success["EventData"]["FailureReason"] = "%%2313"

    injected = failures + [success]
    return events[:at_index + 1] + injected + events[at_index + 1:]

def _build_password_change_event(event_id: int, time, subject: dict, target: dict) -> dict:
    return {
        "EventID": event_id,
        "TimeCreated": time.isoformat(),
        "Computer": "dc01.corp.local",
        "Channel": "Security",
        "EventData": {
            "SubjectUserSid": _sid_for(subject["external_id"]),
            "SubjectUserName": subject["username"],
            "SubjectDomainName": DOMAIN,
            "SubjectLogonId": "0x0",
            "TargetUserSid": _sid_for(target["external_id"]),
            "TargetUserName": target["username"],
            "TargetDomainName": DOMAIN,
        },
    }

def generate_benign_password_change_events(seed: int, identities: list[dict], count: int, start_time) -> list[dict]:
    rng = random.Random(seed)
    events = []
    current_time = start_time
    for _ in range(count):
        current_time += timedelta(hours=rng.randint(1, 48))
        target = rng.choice(identities)

        if rng.random() < 0.7:
            events.append(_build_password_change_event(4723, current_time, target, target))
        else:
            admin = rng.choice([i for i in identities if i != target])
            events.append(_build_password_change_event(4724, current_time, admin, target))

    return events

def inject_mass_password_reset_scenario(events: list[dict], seed: int, identities: list[dict], at_index: int) -> list[dict]:
    rng = random.Random(seed)
    target = rng.choice(identities)
    admin = rng.choice([i for i in identities if i != target])

    current_time = datetime.fromisoformat(events[at_index]["TimeCreated"]) + timedelta(seconds=5)

    injected = []
    for _ in range(2):
        injected.append(_build_password_change_event(4724, current_time, admin, target))
        current_time += timedelta(minutes=rng.randint(1, 5))

    return events[:at_index + 1] + injected + events[at_index + 1:]

SENSITIVE_GROUPS = ["Domain Admins", "Enterprise Admins"]
NON_SENSITIVE_GROUP = "Marketing Team"

def _build_group_membership_event(time, subject: dict, member: dict, group_name: str) -> dict:
    n = int(subject["external_id"].rsplit("-", 1)[1])
    return {
        "EventID": 4728,
        "TimeCreated": time.isoformat(),
        "Computer": "dc01.corp.local",
        "Channel": "Security",
        "EventData": {
            "SubjectUserSid": _sid_for(subject["external_id"]),
            "SubjectUserName": subject["username"],
            "SubjectDomainName": DOMAIN,
            "SubjectLogonId": "0x0",
            "MemberName": member["username"],
            "MemberSid": _sid_for(member["external_id"]),
            "TargetUserName": group_name,
            "TargetDomainName": DOMAIN,
            "TargetSid": f"S-1-5-21-111111111-222222222-333333333-{9000 + n}",
        },
    }

def generate_benign_group_membership_events(seed: int, identities: list[dict], count: int, start_time) -> list[dict]:
    rng = random.Random(seed)
    events = []
    current_time = start_time
    for _ in range(count):
        current_time += timedelta(hours=rng.randint(1, 72))
        subject = rng.choice(identities)
        member = rng.choice([i for i in identities if i != subject])
        events.append(_build_group_membership_event(current_time, subject, member, NON_SENSITIVE_GROUP))

    return events

def inject_privilege_escalation_scenario(events: list[dict], seed: int, identities: list[dict], at_index: int) -> list[dict]:
    rng = random.Random(seed)
    subject = rng.choice(identities)
    member = rng.choice([i for i in identities if i != subject])
    sensitive_group = SENSITIVE_GROUPS[0]

    current_time = datetime.fromisoformat(events[at_index]["TimeCreated"]) + timedelta(seconds=5)
    injected = [_build_group_membership_event(current_time, subject, member, sensitive_group)]

    return events[:at_index + 1] + injected + events[at_index + 1:]

def inject_long_session_scenario(events: list[dict], seed: int, identities: list[dict], devices: list[dict], at_index: int, duration_minutes: int = 600) -> list[dict]:
    rng = random.Random(seed)
    identity = rng.choice(identities)
    device = rng.choice([d for d in devices if d["device_type"] in ("workstation", "server")])
    logon_type = rng.choice(LOGON_TYPES)
    source_ip = f"10.0.{rng.randint(1, 20)}.{rng.randint(2, 254)}"
    source_port = rng.randint(49152, 65535)
    target_logon_id = f"0x{rng.randint(0x10000, 0xffffff):x}"

    logon_time = datetime.fromisoformat(events[at_index]["TimeCreated"]) + timedelta(seconds=5)
    logon_event = _build_event(4624, logon_time, identity, device, logon_type, source_ip, source_port, target_logon_id=target_logon_id)

    logoff_time = logon_time + timedelta(minutes=duration_minutes)
    logoff_event = _build_logoff_event(logoff_time, identity, device, target_logon_id)

    injected = [logon_event, logoff_event]
    return events[:at_index + 1] + injected + events[at_index + 1:]
