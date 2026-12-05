import hashlib
import random
from datetime import datetime, timedelta, timezone

MX_DEVICE_MAC = "aa:bb:cc:00:ff:01"

# (message, signature, classification) — benign Snort-style noise, kept free of every
# MERAKI-001/002/003/004/005/007/008 trigger substring
IDS_MESSAGES = [
    ("informational: DNS query observed", "SNORT: DNS query response", "Not Suspicious Traffic"),
    ("heads up: outbound NTP sync", "SNORT: NTP monitor list query", "Unknown Traffic"),
    ("informational: TLS handshake completed", "SNORT: TLS client hello", "Not Suspicious Traffic"),
    ("informational: ICMP echo observed", "SNORT: ICMP PING", "Generic Protocol Command Decode"),
    ("informational: DHCP lease renewal", "SNORT: DHCP request", "Not Suspicious Traffic"),
    ("informational: ARP broadcast observed", "SNORT: ARP request", "Unknown Traffic"),
]

# (canonicalName, fileType, host + path) — ordinary non-.exe files, never "invoice"
BENIGN_FILES = [
    ("report.pdf", "pdf", "docs.example.edu/downloads/report.pdf"),
    ("syllabus.docx", "docx", "lms.example.edu/files/syllabus.docx"),
    ("logo.png", "png", "www.example.edu/static/logo.png"),
    ("presentation.pptx", "pptx", "media.example.org/media/presentation.pptx"),
    ("update.pkg", "pkg", "updates.example.com/updates/update.pkg"),
    ("readme.txt", "txt", "files.example.org/files/readme.txt"),
]

# (message, serverName, nbarApplication) — never "unsupported cipher" or "decrypt failed"
TLS_MESSAGES = [
    ("session established successfully", "www.google.com", "google-services"),
    ("certificate validated", "login.microsoftonline.com", "ms-office365"),
    ("handshake completed", "api.cloudflare.com", "cloudflare"),
    ("renegotiation observed", "www.youtube.com", "youtube"),
]

def _eligible_devices(devices: list[dict]) -> list[dict]:
    return [d for d in devices if d["device_type"] in ("workstation", "server")]

# injectors need a device whose primary_identity_id is guaranteed non-None so group_by:
# identity_id correlation actually resolves — only workstations get one (Task 2), servers don't
def _identity_bearing_devices(devices: list[dict]) -> list[dict]:
    return [d for d in devices if d["device_type"] == "workstation"]

# real Dashboard API shape: ISO-8601, always 6-digit microseconds, Z suffix
def _meraki_ts(time) -> str:
    return time.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

def _build_ids_alert_event(rng: random.Random, time, device: dict) -> dict:
    message, signature, classification = rng.choice(IDS_MESSAGES)
    return {
        "ts": _meraki_ts(time),
        "eventType": "IDS Alert",
        "deviceMac": MX_DEVICE_MAC,
        "clientMac": device["mac_address"],
        "srcIp": device["ip"],
        "destIp": f"203.0.113.{rng.randint(1, 254)}",
        "protocol": rng.choice(["tcp", "udp", "icmp"]),
        "classification": classification,
        "priority": rng.choice(["2", "3"]),
        "message": message,
        "signature": signature,
        "sigSource": "IDS-Alert",
        "ruleId": f"meraki:intrusion/snort/GID/1/SID/{rng.randint(1000, 59999)}",
        "blocked": rng.choice([True, False]),
    }

def _build_file_scanned_event(rng: random.Random, time, device: dict) -> dict:
    canonical_name, file_type, location = rng.choice(BENIGN_FILES)
    file_hash = hashlib.sha256(f"{canonical_name}-{time.isoformat()}".encode()).hexdigest()
    dest_ip = f"198.51.100.{rng.randint(1, 254)}"
    destination_port = rng.choice([80, 443])
    protocol = "https" if destination_port == 443 else "http"
    return {
        "ts": _meraki_ts(time),
        "eventType": "File Scanned",
        "clientName": device["hostname"],
        "clientMac": device["mac_address"],
        "clientIp": device["ip"],
        "srcIp": device["ip"],
        "destIp": dest_ip,
        "protocol": protocol,
        "uri": f"{protocol}://{location}",
        "canonicalName": canonical_name,
        "destinationPort": destination_port,
        "fileHash": file_hash,
        "fileType": file_type,
        "disposition": "clean",
        "action": "allowed",
        "fileSizeBytes": rng.randint(1000, 5000000),
    }

def _build_tls_decrypt_alert_event(rng: random.Random, time, device: dict) -> dict:
    message, server_name, nbar_application = rng.choice(TLS_MESSAGES)
    return {
        "ts": _meraki_ts(time),
        "eventType": "TLS Decrypt Alert",
        "clientName": device["hostname"],
        "clientIp": device["ip"],
        "srcIp": device["ip"],
        "destIp": f"203.0.113.{rng.randint(1, 254)}",
        "protocol": "tcp",
        "message": message,
        "serverName": server_name,
        "nbarApplication": nbar_application,
        "sourcePort": rng.randint(1024, 65535),
        "destinationPort": 443,
        "errorCode": "0",
        # every generated TLS session is client-initiated (srcIp = client, destinationPort 443), the
        # shape the spec's vendor example pairs with direction 1 - don't invent the other value
        "direction": 1,
    }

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
            event = _build_ids_alert_event(rng, current_time, device)
        elif roll < 0.85:
            event = _build_file_scanned_event(rng, current_time, device)
        else:
            event = _build_tls_decrypt_alert_event(rng, current_time, device)

        events.append(event)

    return events

def inject_ids_alert_burst_scenario(events: list[dict], seed: int, identities: list[dict], devices: list[dict], at_index: int) -> list[dict]:
    rng = random.Random(seed)
    device = rng.choice(_identity_bearing_devices(devices))

    current_time = datetime.fromisoformat(events[at_index]["ts"]) + timedelta(seconds=5)

    burst = []
    for _ in range(6):
        event = _build_ids_alert_event(rng, current_time, device)
        event["_injected_burst"] = True
        burst.append(event)
        current_time += timedelta(seconds=rng.randint(5, 15))

    return events[:at_index + 1] + burst + events[at_index + 1:]

def inject_malicious_file_then_alert_scenario(events: list[dict], seed: int, identities: list[dict], devices: list[dict], at_index: int) -> list[dict]:
    rng = random.Random(seed)
    device = rng.choice(_identity_bearing_devices(devices))

    current_time = datetime.fromisoformat(events[at_index]["ts"]) + timedelta(seconds=5)

    file_event = _build_file_scanned_event(rng, current_time, device)
    file_event["disposition"] = "malicious"
    file_event["canonicalName"] = "loader.bin"
    file_event["uri"] = f"{file_event['protocol']}://cdn-dl.example.net/payload/loader.bin"
    file_event["fileType"] = "bin"
    file_event["action"] = "blocked"

    current_time += timedelta(seconds=rng.randint(2, 10))
    alert_event = _build_ids_alert_event(rng, current_time, device)
    alert_event["blocked"] = False
    alert_event["priority"] = "2"
    alert_event["clientMac"] = device["mac_address"]

    injected = [file_event, alert_event]
    return events[:at_index + 1] + injected + events[at_index + 1:]
