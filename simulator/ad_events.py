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

# ---- lockout / account / group / kerberos / audit events (MS Security auditing samples, version 0 kerberos) ----

DC_COMPUTER = "dc01.corp.local"
REALM = "CORP.LOCAL"
# identities that create accounts in benign noise - the school's IT staff, by id so a quieted list doesn't shift them
IT_ADMIN_IDS = ("user-001", "user-002")
BENIGN_LOCAL_GROUP = "Remote Desktop Users"

def _dc_event(event_id: int, time, event_data: dict, computer: str = DC_COMPUTER) -> dict:
    return {"EventID": event_id, "TimeCreated": time.isoformat(), "Computer": computer, "Channel": "Security", "EventData": event_data}

def _subject(identity: dict, logon_id: str = "0x3e7") -> dict:
    return {"SubjectUserSid": _sid_for(identity["external_id"]), "SubjectUserName": identity["username"], "SubjectDomainName": DOMAIN, "SubjectLogonId": logon_id}

def build_lockout_event(time, identity: dict, caller_host: str) -> dict:
    # TargetDomainName carries the caller computer on a 4740; the subject is the DC's machine account
    return _dc_event(4740, time, {
        "TargetUserName": identity["username"], "TargetDomainName": caller_host.upper(), "TargetSid": _sid_for(identity["external_id"]),
        "SubjectUserSid": "S-1-5-18", "SubjectUserName": "DC01$", "SubjectDomainName": DOMAIN, "SubjectLogonId": "0x3e7",
    })

def build_account_created_event(time, creator: dict, new_username: str) -> dict:
    rid = 5000 + sum(map(ord, new_username)) % 4000
    return _dc_event(4720, time, {
        "TargetUserName": new_username, "TargetDomainName": DOMAIN, "TargetSid": f"S-1-5-21-111111111-222222222-333333333-{rid}",
        **_subject(creator, "0x30dc2"), "PrivilegeList": "-", "SamAccountName": new_username, "DisplayName": new_username.replace(".", " ").title(),
        "UserPrincipalName": f"{new_username}@corp.local", "HomeDirectory": "-", "HomePath": "-", "ScriptPath": "-", "ProfilePath": "-",
        "UserWorkstations": "-", "PasswordLastSet": "%%1794", "AccountExpires": "%%1794", "PrimaryGroupId": "513", "AllowedToDelegateTo": "-",
        "OldUacValue": "0x0", "NewUacValue": "0x15", "UserAccountControl": "%%2080 %%2082 %%2084", "UserParameters": "%%1793", "SidHistory": "-",
        "LogonHours": "%%1797",
    })

def build_group_add_event(time, subject: dict, member: dict, group_name: str, event_id: int = 4732, computer: str = DC_COMPUTER) -> dict:
    local = event_id == 4732
    return _dc_event(event_id, time, {
        "MemberName": f"CN={member['username']},OU=Staff,DC=corp,DC=local", "MemberSid": _sid_for(member["external_id"]),
        "TargetUserName": group_name, "TargetDomainName": "BUILTIN" if local else DOMAIN,
        "TargetSid": "S-1-5-32-544" if group_name == "Administrators" else f"S-1-5-21-111111111-222222222-333333333-{519 if not local else 555}",
        **_subject(subject, "0x3031e"), "PrivilegeList": "-",
    }, computer)

def build_tgt_request_event(time, identity: dict, source_ip: str, encryption: str = "0x12", pre_auth: str = "2") -> dict:
    return _dc_event(4768, time, {
        "TargetUserName": identity["username"], "TargetDomainName": REALM, "TargetSid": _sid_for(identity["external_id"]),
        "ServiceName": "krbtgt", "ServiceSid": "S-1-5-21-111111111-222222222-333333333-502", "TicketOptions": "0x40810010",
        "Status": "0x0", "TicketEncryptionType": encryption, "PreAuthType": pre_auth, "IpAddress": f"::ffff:{source_ip}", "IpPort": "49273",
        "CertIssuerName": "", "CertSerialNumber": "", "CertThumbprint": "",
    })

def build_service_ticket_event(time, identity: dict, service_name: str, source_ip: str, encryption: str = "0x12") -> dict:
    return _dc_event(4769, time, {
        "TargetUserName": f"{identity['username']}@{REALM}", "TargetDomainName": REALM, "ServiceName": service_name,
        "ServiceSid": "S-1-5-21-111111111-222222222-333333333-1104", "TicketOptions": "0x40810000", "TicketEncryptionType": encryption,
        "IpAddress": f"::ffff:{source_ip}", "IpPort": "49272", "Status": "0x0", "LogonGuid": "{2f88a203-e2b0-4991-7ae5-915add224687}",
        "TransmittedServices": "-",
    })

def build_log_cleared_event(time, subject: dict, computer: str = "dc01") -> dict:
    return {
        "EventID": 1102, "TimeCreated": time.isoformat(), "Computer": f"{computer}.corp.local", "Channel": "Security",
        "UserData": {"LogFileCleared": _subject(subject, "0x55cd1d")},
    }

def build_logon_event(time, identity: dict, target_host: str, source_ip: str, logon_type: int, workstation: str | None = None) -> dict:
    event = _build_event(4624, time, identity, {"hostname": target_host}, logon_type, source_ip, 50000, target_logon_id="0x5a7d21")
    event["EventData"]["WorkstationName"] = workstation or "-"
    return event

def _service_names(devices: list[dict]) -> list[str]:
    servers = [d["hostname"] for d in devices if d["device_type"] == "server"]
    return [f"cifs/{h}" for h in servers] + [f"http/{h}" for h in servers] + ["ldap/dc01"]

# routine directory traffic around the logons: AES tickets with pre-auth, a forgotten password now and then,
# IT creating an account, a teacher given RDP rights. none of it on its own is an attack
def benign_extra_event(rng: random.Random, time, identities: list[dict], devices: list[dict]) -> list[dict]:
    identity = rng.choice(identities)
    machines = [d for d in devices if d["device_type"] in ("workstation", "server")]
    device = rng.choice(machines)
    roll = rng.random()
    if roll < 0.35:
        return [build_tgt_request_event(time, identity, device["ip"])]
    if roll < 0.80:
        return [build_service_ticket_event(time, identity, rng.choice(_service_names(devices)), device["ip"])]
    if roll < 0.88:
        # stale passwords on phones and saved portal logins: most lockouts are called from the portal server
        portal = [d for d in machines if d["hostname"].startswith("appserver-")]
        caller = portal[0] if portal and rng.random() < 0.6 else device
        return [build_lockout_event(time, identity, caller["hostname"])]
    if roll < 0.92:
        it_admins = [i for i in identities if i["external_id"] in IT_ADMIN_IDS]
        if not it_admins:
            return [build_tgt_request_event(time, identity, device["ip"])]
        return [build_account_created_event(time, rng.choice(it_admins), f"student.{rng.randint(10000, 99999)}")]
    students = [d for d in devices if d.get("ip", "").startswith("10.10.30.")]
    if roll < 0.96 and students:
        # every domain-joined student machine touches the DC over the network for GPO/SYSVOL at logon
        student = rng.choice(students)
        return [build_logon_event(time, identity, "dc01", student["ip"], 3, workstation=student["hostname"])]
    member = rng.choice(identities)
    it_admins = [i for i in identities if i["external_id"] in IT_ADMIN_IDS]
    return [build_group_add_event(time, it_admins[0] if it_admins else identity, member, BENIGN_LOCAL_GROUP)]

def generate_benign_ad_extras(seed: int, identities: list[dict], devices: list[dict], count: int, start_time) -> list[dict]:
    rng = random.Random(f"{seed}:extras")
    events = []
    current_time = start_time
    for _ in range(count):
        current_time += timedelta(minutes=rng.randint(1, 20))
        events += benign_extra_event(rng, current_time, identities, devices)
    return events

# ---- attack scenarios: plain event lists, shared by test_soc_e2e replays and simulator/live ----

def _student_ip(host: dict) -> str:
    return f"10.10.30.{200 + int(host['external_id'].rsplit('-', 1)[1]) % 50}"

def scenario_lockout_burst(start, identity: dict, host: dict) -> list[dict]:
    lockouts = [build_lockout_event(start + timedelta(minutes=i * 2), identity, host["hostname"]) for i in range(3)]
    success = build_logon_event(start + timedelta(minutes=6), identity, host["hostname"], host["ip"], 2, workstation=host["hostname"])
    return lockouts + [success]

def scenario_student_rdp_server(start, identity: dict, host: dict, server: str) -> list[dict]:
    return [build_logon_event(start, identity, server, _student_ip(host), 10, workstation=host["hostname"])]

def scenario_student_dc_logon(start, identity: dict, host: dict) -> list[dict]:
    return [build_logon_event(start, identity, "dc01", _student_ip(host), 10, workstation=host["hostname"])]

def scenario_kerberoasting(start, identity: dict, host: dict, devices: list[dict]) -> list[dict]:
    services = _service_names(devices)
    return [build_service_ticket_event(start + timedelta(seconds=30 * i), identity, services[i % len(services)], host["ip"], encryption="0x17") for i in range(5)]

# mimikatz/rubeus asktgt with an NT hash: pre-auth succeeds, but with the RC4 key no AES client ever uses
def scenario_overpass_the_hash(start, identity: dict, host: dict) -> list[dict]:
    return [build_tgt_request_event(start, identity, host["ip"], encryption="0x17")]

def scenario_asrep_roast(start, identity: dict, host: dict) -> list[dict]:
    return [build_tgt_request_event(start, identity, host["ip"], encryption="0x17", pre_auth="0")]

# a local group and a local log: both land on the workstation itself
def scenario_admin_add_log_cleared(start, identity: dict, host: dict) -> list[dict]:
    add = build_group_add_event(start, identity, identity, "Administrators", computer=f"{host['hostname']}.corp.local")
    add["EventData"]["MemberName"] = "-"
    return [add,
            build_log_cleared_event(start + timedelta(minutes=3), identity, computer=host["hostname"])]

def scenario_universal_admin_add(start, identity: dict, subject: dict) -> list[dict]:
    return [build_group_add_event(start, subject, identity, "Enterprise Admins", event_id=4756)]

def scenario_account_creation_burst(start, identity: dict) -> list[dict]:
    return [build_account_created_event(start + timedelta(minutes=i), identity, f"svc.backup{i}") for i in range(5)]

def scenario_backdoor_account(start, identity: dict, host: dict) -> list[dict]:
    attacker_ip = "203.0.113.77"
    failures = [_build_event(4625, start + timedelta(seconds=i * 3), identity, host, 3, attacker_ip, 51000 + i) for i in range(5)]
    success = build_logon_event(start + timedelta(seconds=30), identity, host["hostname"], attacker_ip, 3, workstation=host["hostname"])
    return failures + [success, build_account_created_event(start + timedelta(minutes=2), identity, "helpdesk.svc")]
