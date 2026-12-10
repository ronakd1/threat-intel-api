import hashlib
import random
from datetime import datetime, timedelta, timezone

# mx-edge's inventory MAC (device-029); test_simulator_meraki_events pins it to the inventory
MX_DEVICE_MAC = "aa:bb:cc:dd:ee:1d"

# (message, signature GID:SID:REV, classification) — routine school traffic Snort flags at low priority,
# none in a category any MERAKI rule keys on
BENIGN_IDS_SIGNATURES = [
    ("PROTOCOL-DNS dns response for rfc1918 10/8 address detected", "1:13249:9", "3"),
    ("POLICY-OTHER HTTP request by IPv4 address attempt", "1:23179:4", "30"),
    ("POLICY-SOCIAL Discord client traffic detected", "1:51341:2", "3"),
    ("BROWSER-PLUGINS Java Web Start launch attempt", "1:24479:3", "4"),
    ("FILE-IDENTIFY Portable Network Graphics file magic detected", "1:16399:11", "30"),
    ("POLICY-OTHER Remote desktop software TeamViewer traffic", "1:44723:2", "3"),
]

# one real-style Snort rule per category the MERAKI rules key on
RULE_IDS_MESSAGES = {
    "MALWARE-CNC": ("MALWARE-CNC Win.Trojan.Agent variant outbound connection", "1:41944:2", "18"),
    "EXPLOIT-KIT": ("EXPLOIT-KIT Multiple exploit kit single digit exe detection", "1:28423:1", "18"),
    "INDICATOR-SCAN": ("INDICATOR-SCAN SSH brute force login attempt", "1:19559:7", "21"),
    "INDICATOR-COMPROMISE": ("INDICATOR-COMPROMISE Suspicious .tk dns query", "1:28042:2", "18"),
    "SENSITIVE-DATA": ("SENSITIVE-DATA U.S. social security numbers without dashes", "138:5:1", "26"),
    "BLACKLIST": ("BLACKLIST User-Agent known malicious user agent BOT/0.1", "1:21255:4", "18"),
}

# (fileType, url) — ordinary classroom downloads, AMP verdict Clean
BENIGN_FILES = [
    ("PDF", "https://docs.google.com/viewer/report.pdf"),
    ("NEW_OFFICE", "https://lms.instructure.com/files/syllabus.docx"),
    ("NEW_OFFICE", "https://onedrive.live.com/download/presentation.pptx"),
    ("ZIP", "https://classroom.google.com/attachments/project-files.zip"),
    ("PDF", "https://www.khanacademy.org/downloads/worksheet.pdf"),
]

# cert-pinned apps the MX can't decrypt - the routine source of TLS Decrypt Alerts
BENIGN_TLS_SERVERS = [
    ("gateway.icloud.com", "17.248.150.20", "icloud"),
    ("zoom.us", "170.114.52.2", "zoom-meetings"),
    ("api.apple.com", "17.253.144.10", "apple-services"),
    ("teams.microsoft.com", "52.113.194.132", "ms-teams"),
]

EXTERNAL_WEB_IPS = ["142.250.72.14", "13.107.42.14", "151.101.1.69", "104.16.132.229"]

TLS_FAILURE_MESSAGE = "Connection to destination failed to be decrypted"

def _eligible_devices(devices: list[dict]) -> list[dict]:
    return [d for d in devices if d["device_type"] in ("workstation", "server")]

# injectors need a device whose primary_identity_id is guaranteed non-None so group_by:
# identity_id correlation actually resolves — only workstations get one
def _identity_bearing_devices(devices: list[dict]) -> list[dict]:
    return [d for d in devices if d["device_type"] == "workstation"]

# real Dashboard API shape: ISO-8601, always 6-digit microseconds, Z suffix
def _meraki_ts(time) -> str:
    return time.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

def _ephemeral_port(rng: random.Random) -> int:
    return rng.randint(49152, 65535)

def build_ids_alert_event(rng: random.Random, time, device: dict, rule: tuple, priority: str, blocked: bool, dest_ip: str, dest_port: int = 443) -> dict:
    message, signature, classification = rule
    gid, sid, _ = signature.split(":")
    return {
        "ts": _meraki_ts(time),
        "eventType": "IDS Alert",
        "deviceMac": MX_DEVICE_MAC,
        "clientMac": device["mac_address"],
        "srcIp": f"{device['ip']}:{_ephemeral_port(rng)}",
        "destIp": f"{dest_ip}:{dest_port}",
        "protocol": "tcp/ip",
        "priority": priority,
        "classification": classification,
        "blocked": blocked,
        "message": message,
        "signature": signature,
        "sigSource": "",
        "ruleId": f"meraki:intrusion/snort/GID/{gid}/SID/{sid}",
    }

def _build_benign_ids_alert_event(rng: random.Random, time, device: dict) -> dict:
    return build_ids_alert_event(rng, time, device, rng.choice(BENIGN_IDS_SIGNATURES), rng.choice(["2", "3"]), rng.choice([True, False]), rng.choice(EXTERNAL_WEB_IPS), rng.choice([80, 443]))

def build_file_scanned_event(rng: random.Random, time, device: dict, file_type: str, uri: str, disposition: str, action: str, canonical_name: str, dest_ip: str) -> dict:
    destination_port = 443 if uri.startswith("https") else 80
    return {
        "ts": _meraki_ts(time),
        "eventType": "File Scanned",
        "clientName": device["hostname"],
        "clientMac": device["mac_address"],
        "clientIp": device["ip"],
        "srcIp": device["ip"],
        "destIp": dest_ip,
        "protocol": "https" if destination_port == 443 else "http",
        "uri": uri,
        "canonicalName": canonical_name,
        "destinationPort": destination_port,
        "fileHash": hashlib.sha256(f"{uri}-{time.isoformat()}".encode()).hexdigest(),
        "fileType": file_type,
        "fileSizeBytes": rng.randint(20000, 5000000),
        "disposition": disposition,
        "action": action,
    }

def _build_benign_file_scanned_event(rng: random.Random, time, device: dict) -> dict:
    file_type, uri = rng.choice(BENIGN_FILES)
    return build_file_scanned_event(rng, time, device, file_type, uri, "Clean", "Allowed", "", rng.choice(EXTERNAL_WEB_IPS))

def build_tls_decrypt_alert_event(rng: random.Random, time, device: dict, server_name: str, dest_ip: str, nbar_application: str, dest_port: int = 443) -> dict:
    source_port = _ephemeral_port(rng)
    return {
        "ts": _meraki_ts(time),
        "eventType": "TLS Decrypt Alert",
        "deviceMac": MX_DEVICE_MAC,
        "clientName": device["hostname"],
        "clientIp": device["ip"],
        "srcIp": f"{device['ip']}:{source_port}",
        "destIp": f"{dest_ip}:{dest_port}",
        "protocol": "tcp",
        "sourcePort": source_port,
        "destinationPort": dest_port,
        "message": TLS_FAILURE_MESSAGE,
        "errorCode": 0,
        "serverName": server_name,
        "direction": 2,
        "nbarApplication": nbar_application,
    }

def _build_benign_tls_decrypt_alert_event(rng: random.Random, time, device: dict) -> dict:
    server_name, dest_ip, nbar_application = rng.choice(BENIGN_TLS_SERVERS)
    return build_tls_decrypt_alert_event(rng, time, device, server_name, dest_ip, nbar_application)

def generate_benign_meraki_events(seed: int, identities: list[dict], devices: list[dict], count: int, start_time) -> list[dict]:
    rng = random.Random(seed)
    eligible_devices = _eligible_devices(devices)

    events = []
    current_time = start_time
    for _ in range(count):
        gap = timedelta(minutes=rng.randint(1, 15)) if rng.random() < 0.85 else timedelta(hours=rng.randint(1, 6))
        current_time += gap

        device = rng.choice(eligible_devices)
        roll = rng.random()
        if roll < 0.45:
            event = _build_benign_ids_alert_event(rng, current_time, device)
        elif roll < 0.85:
            event = _build_benign_file_scanned_event(rng, current_time, device)
        else:
            event = _build_benign_tls_decrypt_alert_event(rng, current_time, device)

        events.append(event)

    return events

def inject_ids_alert_burst_scenario(events: list[dict], seed: int, identities: list[dict], devices: list[dict], at_index: int) -> list[dict]:
    rng = random.Random(seed)
    device = rng.choice(_identity_bearing_devices(devices))

    current_time = datetime.fromisoformat(events[at_index]["ts"]) + timedelta(seconds=5)

    burst = []
    for _ in range(6):
        event = _build_benign_ids_alert_event(rng, current_time, device)
        event["_injected_burst"] = True
        burst.append(event)
        current_time += timedelta(seconds=rng.randint(5, 15))

    return events[:at_index + 1] + burst + events[at_index + 1:]

def inject_malicious_file_then_alert_scenario(events: list[dict], seed: int, identities: list[dict], devices: list[dict], at_index: int) -> list[dict]:
    rng = random.Random(seed)
    device = rng.choice(_identity_bearing_devices(devices))

    current_time = datetime.fromisoformat(events[at_index]["ts"]) + timedelta(seconds=5)
    file_event = build_file_scanned_event(rng, current_time, device, "MS_EXE", "http://cdn-dl.example.net/payload/invoice_8812.exe",
                                          "Malicious", "Blocked", "W32.Agent.Trojan::1201", "198.51.100.23")

    # the blocked dropper had a sibling that got through: its C2 beacon follows, unblocked
    current_time += timedelta(seconds=rng.randint(2, 10))
    alert_event = build_ids_alert_event(rng, current_time, device, RULE_IDS_MESSAGES["MALWARE-CNC"], "1", False, "198.51.100.23")

    return events[:at_index + 1] + [file_event, alert_event] + events[at_index + 1:]

# ---- scenarios for the MERAKI-026/031/032 rules: plain event lists, shared by test_soc_e2e and simulator/live ----

# modeled on Talos PUA-OTHER coin-miner signatures; the exact msg/SID weren't verifiable, rules key on "cryptocurrency"
CRYPTOMINER_IDS = ("PUA-OTHER XMRig cryptocurrency mining pool connection attempt", "1:45549:1", "18")

def scenario_cryptominer_ids(start, host: dict) -> list[dict]:
    rng = random.Random(f"miner:{host['hostname']}")
    return [build_ids_alert_event(rng, start, host, CRYPTOMINER_IDS, "2", True, "45.9.148.117", 3333)]

def scenario_lnk_download(start, host: dict) -> list[dict]:
    rng = random.Random(f"lnk:{host['hostname']}")
    return [build_file_scanned_event(rng, start, host, "OTHER", "http://files.example-share.net/d/Report.pdf.lnk", "Clean", "Allowed", "", "185.199.110.153")]

def scenario_malicious_document(start, host: dict) -> list[dict]:
    rng = random.Random(f"maldoc:{host['hostname']}")
    return [build_file_scanned_event(rng, start, host, "PDF", "http://cdn-dl.example.net/docs/report.pdf", "Malicious", "Blocked", "PDF.Exploit.Agent::1201", "198.51.100.23")]
