import re
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network
from urllib.parse import urlsplit, urlunsplit

HASH_PATTERN = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$")

def normalize_ip(value: str):
    address = ip_address(value)
    if not address.is_global:
        raise ValueError("only global ip addresses can be normalized")

    version = "ipv4" if address.version == 4 else "ipv6"
    return version, str(address)

def normalize_domain(value: str):
    return value.lower().rstrip(".")

def normalize_url(value: str):
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https"):
        raise ValueError("only http/https URLs can be normalized")

    if not parts.hostname:
        raise ValueError("URL is missing a host")

    default_port = {"http": 80, "https": 443}[parts.scheme]
    if parts.port and parts.port != default_port:
        netloc = f"{parts.hostname}:{parts.port}"
    else:
        netloc = parts.hostname

    canonical = urlunsplit((parts.scheme, netloc, parts.path, parts.query, ""))
    return "url", canonical

def normalize_hash(value: str):
    canonical = value.lower()
    if not HASH_PATTERN.match(canonical):
        raise ValueError("not a recognized md5/sha1/sha256 hash")

    return "hash", canonical

def normalize_cidr(value: str):
    network = ip_network(value, strict=False)
    return "cidr", str(network)

# per-EventID EventData field names, from MS Security auditing schema
_SUBJECT_FIELDS = ("SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId")

AD_ATTRIBUTE_FIELDS = {
    4624: _SUBJECT_FIELDS + (
        "TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType", "LogonProcessName",
        "AuthenticationPackageName", "WorkstationName", "LogonGuid", "TransmittedServices", "LmPackageName", "KeyLength",
        "ProcessId", "ProcessName", "IpAddress", "IpPort", "ImpersonationLevel", "RestrictedAdminMode",
        "TargetOutboundUserName", "TargetOutboundDomainName", "VirtualAccount", "TargetLinkedLogonId", "ElevatedToken",
    ),
    4625: _SUBJECT_FIELDS + (
        "TargetUserSid", "TargetUserName", "TargetDomainName", "Status", "FailureReason", "SubStatus", "LogonType",
        "LogonProcessName", "AuthenticationPackageName", "WorkstationName", "TransmittedServices", "LmPackageName",
        "KeyLength", "ProcessId", "ProcessName", "IpAddress", "IpPort",
    ),
    4634: ("TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType"),
    4723: _SUBJECT_FIELDS + ("TargetUserName", "TargetDomainName", "TargetSid", "PrivilegeList"),
    4724: _SUBJECT_FIELDS + ("TargetUserName", "TargetDomainName", "TargetSid"),
    4728: _SUBJECT_FIELDS + ("MemberName", "MemberSid", "TargetUserName", "TargetDomainName", "TargetSid", "PrivilegeList"),
}

def _ad_attributes(event_id: int, event_data: dict, **extra):
    attributes = {"EventID": event_id}
    for field in AD_ATTRIBUTE_FIELDS.get(event_id, ()):
        if field in event_data:
            attributes[field] = event_data[field]
    attributes.update(extra)
    return attributes

# one host form across sources so cross-source rules can group_by hostname; raw payload keeps the FQDN
def _canonical_hostname(name: str | None):
    if not name or name == "-":
        return None
    return name.split(".", 1)[0].lower()

# MDE DeviceProcessEvents columns
DEFENDER_ATTRIBUTE_FIELDS = (
    "DeviceId", "ActionType", "FileName", "FolderPath", "SHA256", "ProcessId", "ProcessCommandLine",
    "AccountDomain", "InitiatingProcessFileName", "InitiatingProcessFolderPath",
    "InitiatingProcessCommandLine", "InitiatingProcessId", "InitiatingProcessAccountName", "ReportId",
)

def _defender_attributes(raw_payload: dict):
    return {field: raw_payload[field] for field in DEFENDER_ATTRIBUTE_FIELDS if field in raw_payload}

def normalize_defender_event(raw_payload: dict) -> dict:
    return {
        "category": "process_execution",
        "action": "process_created",
        "outcome": "observed",
        "username": raw_payload["AccountName"],
        "hostname": _canonical_hostname(raw_payload["DeviceName"]),
        "src_ip": None,
        "attributes": _defender_attributes(raw_payload),
        "event_time": datetime.fromisoformat(raw_payload["Timestamp"]),
    }

# per-eventType field names, from Meraki MX security appliance event log API
IDS_ALERT_ATTRIBUTE_FIELDS = (
    "deviceMac", "clientMac", "srcIp", "destIp", "protocol", "classification", "priority", "message",
    "signature", "sigSource", "ruleId", "blocked",
)
# vendor "action" (Allowed/Blocked) is stored as vendor_action - a bare "action" key is shadowed by the
# NormalizedEvent.action column during rule matching
FILE_SCANNED_ATTRIBUTE_FIELDS = (
    "clientName", "clientMac", "clientIp", "srcIp", "destIp", "protocol", "uri", "canonicalName",
    "destinationPort", "fileHash", "fileType", "disposition", "fileSizeBytes",
)
TLS_DECRYPT_ALERT_ATTRIBUTE_FIELDS = (
    "deviceMac", "clientName", "clientIp", "srcIp", "destIp", "protocol", "message", "serverName", "nbarApplication",
    "sourcePort", "destinationPort", "errorCode", "direction",
)

MERAKI_ATTRIBUTE_FIELDS = {
    "IDS Alert": IDS_ALERT_ATTRIBUTE_FIELDS,
    "File Scanned": FILE_SCANNED_ATTRIBUTE_FIELDS,
    "TLS Decrypt Alert": TLS_DECRYPT_ALERT_ATTRIBUTE_FIELDS,
}

MERAKI_ACTIONS = {
    "IDS Alert": "ids_alert",
    "File Scanned": "file_scanned",
    "TLS Decrypt Alert": "tls_decrypt_alert",
}

# IDS/TLS carry "ip:port", File Scanned a bare ip
def _split_host_port(value: str):
    host, sep, port = value.rpartition(":")
    if sep and port.isdigit() and host.count(".") == 3:
        return host, int(port)
    return value, None

def _meraki_outcome(event_type: str, raw_payload: dict):
    if event_type == "IDS Alert":
        return "blocked" if raw_payload["blocked"] else "allowed"
    if event_type == "File Scanned":
        return raw_payload["action"].lower()
    return "failed"

def normalize_meraki_event(raw_payload: dict) -> dict:
    event_type = raw_payload["eventType"]
    src_ip, sport = _split_host_port(raw_payload["srcIp"])
    dst_ip, dport = _split_host_port(raw_payload["destIp"])

    attributes = {field: raw_payload[field] for field in MERAKI_ATTRIBUTE_FIELDS[event_type] if field in raw_payload}
    sport = raw_payload.get("sourcePort", sport)
    dport = raw_payload.get("destinationPort", dport)
    if sport is not None:
        attributes["sport"] = sport
    if dport is not None:
        attributes["dport"] = dport
    if event_type == "File Scanned":
        attributes["vendor_action"] = raw_payload["action"]

    client_mac = raw_payload.get("clientMac")
    return {
        "category": "network_security",
        "action": MERAKI_ACTIONS[event_type],
        "outcome": _meraki_outcome(event_type, raw_payload),
        "username": None,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "attributes": attributes,
        "event_time": datetime.fromisoformat(raw_payload["ts"]),
        "client_mac": client_mac.lower() if client_mac else None,
        "client_ip": raw_payload.get("clientIp"),
    }

# Meraki MX syslog (RFC 5424 prefix as a collector receives it): "<134>1 <epoch.nanos> <device> <type> <body>"
MERAKI_SYSLOG_HEADER = re.compile(r"^<\d+>1 (\d+)\.(\d+) (\S+) (firewall|urls) (.+)$")
INTERNAL_NETWORK = ip_network("10.10.0.0/16")

def _syslog_pairs(body: str) -> dict:
    pairs = {}
    for token in body.split():
        key, sep, value = token.partition("=")
        if not sep:
            raise ValueError(f"bad syslog token: {token}")
        pairs[key] = value
    return pairs

def _syslog_port(value: str) -> int:
    if not value.isdigit():
        raise ValueError(f"bad port: {value}")
    return int(value)

def normalize_meraki_syslog_line(line: str) -> dict:
    match = MERAKI_SYSLOG_HEADER.match(line)
    if not match:
        raise ValueError("not a meraki firewall/urls syslog line")
    seconds, fraction, _device, kind, body = match.groups()
    event_time = datetime.fromtimestamp(int(seconds), timezone.utc) + timedelta(microseconds=int(fraction[:6].ljust(6, "0")))

    marker = " pattern: " if kind == "firewall" else " request: "
    fields, sep, tail = body.partition(marker)
    if not sep:
        raise ValueError(f"missing{marker.rstrip()}")
    pairs = _syslog_pairs(fields)
    try:
        src, dst, mac = pairs["src"], pairs["dst"], pairs["mac"]
    except KeyError as missing:
        raise ValueError(f"missing {missing}")

    src_ip, sport = _split_host_port(src)
    dst_ip, dport = _split_host_port(dst)
    attributes = {"mac": mac}

    if kind == "firewall":
        attributes.update({"protocol": pairs.get("protocol"), "sport": _syslog_port(pairs.get("sport", "")), "dport": _syslog_port(pairs.get("dport", "")), "pattern": tail})
        category, action, event_type = "network_connection", "connection", "firewall"
        outcome = "denied" if tail.startswith("deny") else "allowed"
    else:
        method, _, url = tail.partition(" ")
        if not url:
            raise ValueError("missing request url")
        attributes.update({"sport": sport, "dport": dport, "method": method, "url": url, "domain": urlsplit(url).hostname})
        category, action, event_type, outcome = "web_request", "http_request", "url", "observed"

    attributes["dst_internal"] = ip_address(dst_ip) in INTERNAL_NETWORK

    return {
        "category": category,
        "action": action,
        "outcome": outcome,
        "username": None,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "mac": mac.lower(),
        "event_type": event_type,
        "attributes": attributes,
        "event_time": event_time,
    }

def normalize_ad_event(raw_payload: dict) -> dict:
    event_id = raw_payload["EventID"]
    event_data = raw_payload["EventData"]
    event_time = datetime.fromisoformat(raw_payload["TimeCreated"])

    if event_id == 4634:
        return {
            "category": "authentication",
            "action": "logoff",
            "outcome": "success",
            "username": event_data["TargetUserName"],
            "hostname": None,
            "src_ip": None,
            "attributes": _ad_attributes(event_id, event_data, logon_id=event_data.get("TargetLogonId")),
            "event_time": event_time,
        }

    if event_id in (4723, 4724):
        return {
            "category": "credential_management",
            "action": "password_change",
            "outcome": "success",
            "username": event_data["TargetUserName"],
            "hostname": None,
            "src_ip": None,
            "attributes": _ad_attributes(event_id, event_data),
            "event_time": event_time,
        }

    if event_id == 4728:
        return {
            "category": "privilege_management",
            "action": "group_membership_change",
            "outcome": "success",
            "username": event_data["MemberName"],
            "hostname": None,
            "src_ip": None,
            "attributes": _ad_attributes(event_id, event_data, group_name=event_data["TargetUserName"]),
            "event_time": event_time,
        }

    outcome = "success" if event_id == 4624 else "failure"

    hostname = _canonical_hostname(event_data.get("WorkstationName")) or _canonical_hostname(raw_payload.get("Computer"))

    extra = {"logon_id": event_data.get("TargetLogonId")} if event_id == 4624 else {}
    attributes = _ad_attributes(event_id, event_data, **extra)

    return {
        "category": "authentication",
        "action": "logon",
        "outcome": outcome,
        "username": event_data["TargetUserName"],
        "hostname": hostname,
        "src_ip": event_data["IpAddress"],
        "attributes": attributes,
        "event_time": event_time,
    }
