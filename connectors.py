import hashlib
import json
from datetime import datetime
from typing import Protocol, TypedDict
import requests
from urllib.parse import urlparse, parse_qs
from config import SIMULATOR_URL, MERAKI_ORG_ID
from database import upsert_identity, upsert_device, upsert_dhcp_lease, insert_security_event, insert_normalized_event, get_identity_by_username, get_identity_by_external_id, security_event_exists, get_device_by_mac, get_device_by_ip_at_time, get_device_by_hostname, is_known_malicious_ip
from normalization import DEFENDER_ACTIONS, normalize_ad_event, normalize_defender_event, normalize_meraki_event, normalize_meraki_syslog_line

# one page per poll; big enough that a 24h backfill drains in minutes, small enough to finish inside the 1-minute beat
PAGE_SIZE = 500

class EventBatch(TypedDict):
    events: list[dict]
    next_cursor: str | None

class Connector(Protocol):
    source: str
    def fetch(self, cursor: str | None) -> EventBatch: ...

class ADConnector:
    source = "ad"

    def fetch(self, cursor: str | None) -> EventBatch:
        params = {"cursor": cursor, "limit": PAGE_SIZE} if cursor else {"limit": PAGE_SIZE}
        response = requests.get(f"{SIMULATOR_URL}/sim/ad/events", params=params, timeout=10)
        response.raise_for_status()
        data = response.json()
        return {"events": data["events"], "next_cursor": data["next_cursor"]}

def _external_event_id(raw_event: dict) -> str:
    # 1102 carries its fields under UserData/LogFileCleared, not EventData
    event_data = raw_event["EventData"] if "EventData" in raw_event else raw_event["UserData"]
    fingerprint = f"{raw_event['EventID']}:{raw_event['TimeCreated']}:{raw_event['Computer']}:{json.dumps(event_data, sort_keys=True)}"
    return hashlib.sha256(fingerprint.encode()).hexdigest()

def ingest_ad_events(events: list[dict]) -> dict:
    persisted = 0
    skipped = 0
    device_types = {}
    normalized_events = []

    for event in events:
        try:
            normalized = normalize_ad_event(event)
            external_event_id = _external_event_id(event)
        except (KeyError, TypeError, ValueError):
            skipped += 1
            continue

        if security_event_exists("ad", external_event_id):
            continue

        raw_event = insert_security_event(
            source="ad",
            external_event_id=external_event_id,
            occurred_at=normalized["event_time"],
            event_type=normalized["action"],
            hostname=event.get("Computer"),
            payload=event,
        )

        # asset enrichment: rules key on what a machine is, not on its name.
        # a 4624's target, and a 4740's caller (the machine the bad passwords came from)
        attributes = normalized.get("attributes", {})
        for host, field in ((attributes.get("target_host"), "target_device_type"),
                            (normalized["hostname"] if normalized["action"] == "lockout" else None, "caller_device_type")):
            if not host:
                continue
            if host not in device_types:
                device = get_device_by_hostname(host)
                device_types[host] = device.device_type if device else None
            if device_types[host]:
                attributes[field] = device_types[host]

        identity = get_identity_by_username(normalized["username"])
        normalized_event = insert_normalized_event(
            raw_event_id=raw_event.id,
            source="ad",
            category=normalized["category"],
            action=normalized["action"],
            outcome=normalized["outcome"],
            identity_id=identity.id if identity else None,
            hostname=normalized["hostname"],
            src_ip=normalized["src_ip"],
            severity="low" if normalized["outcome"] == "success" else "medium",
            attributes=attributes,
            event_time=normalized["event_time"],
        )
        normalized_events.append(normalized_event)
        persisted += 1

    return {"fetched": len(events), "persisted": persisted, "skipped": skipped, "normalized_events": normalized_events}

class DefenderConnector:
    source = "defender"

    def fetch(self, cursor: str | None) -> EventBatch:
        params = {"cursor": cursor, "limit": PAGE_SIZE} if cursor else {"limit": PAGE_SIZE}
        response = requests.get(f"{SIMULATOR_URL}/sim/defender/events", params=params, timeout=10)
        response.raise_for_status()
        data = response.json()
        return {"events": data["events"], "next_cursor": data["next_cursor"]}

def _external_defender_event_id(raw_event: dict) -> str:
    fingerprint = f"{raw_event['DeviceId']}:{raw_event['ReportId']}:{raw_event['Timestamp']}"
    return hashlib.sha256(fingerprint.encode()).hexdigest()

def ingest_defender_events(events: list[dict]) -> dict:
    persisted = 0
    skipped = 0
    normalized_events = []

    unsupported = {}

    for event in events:
        action_type = event.get("ActionType") if isinstance(event, dict) else None
        if action_type is not None and action_type not in DEFENDER_ACTIONS:
            unsupported[action_type] = unsupported.get(action_type, 0) + 1
            skipped += 1
            continue
        try:
            normalized = normalize_defender_event(event)
            external_event_id = _external_defender_event_id(event)
        except (KeyError, TypeError, ValueError):
            skipped += 1
            continue

        if security_event_exists("defender", external_event_id):
            continue

        raw_event = insert_security_event(
            source="defender",
            external_event_id=external_event_id,
            occurred_at=normalized["event_time"],
            event_type="process_creation" if normalized["category"] == "process_execution" else normalized["action"],
            hostname=event.get("DeviceName"),
            payload=event,
        )

        identity = get_identity_by_username(normalized["username"])
        normalized_event = insert_normalized_event(
            raw_event_id=raw_event.id,
            source="defender",
            category=normalized["category"],
            action=normalized["action"],
            outcome=normalized["outcome"],
            identity_id=identity.id if identity else None,
            hostname=normalized["hostname"],
            src_ip=None,
            severity="low",
            attributes=normalized.get("attributes", {}),
            event_time=normalized["event_time"],
        )
        normalized_events.append(normalized_event)
        persisted += 1

    return {"fetched": len(events), "persisted": persisted, "skipped": skipped, "unsupported": unsupported, "normalized_events": normalized_events}

class MerakiConnector:
    source = "meraki"

    # real Dashboard API paging: cursor is the startingAfter token from the Link header's rel=next
    def fetch(self, cursor: str | None) -> EventBatch:
        params = {"perPage": PAGE_SIZE, "startingAfter": cursor} if cursor else {"perPage": PAGE_SIZE}
        response = requests.get(f"{SIMULATOR_URL}/sim/meraki/api/v1/organizations/{MERAKI_ORG_ID}/appliance/security/events", params=params, timeout=10)
        response.raise_for_status()
        next_url = response.links.get("next", {}).get("url")
        next_cursor = parse_qs(urlparse(next_url).query).get("startingAfter", [None])[0] if next_url else None
        return {"events": response.json(), "next_cursor": next_cursor}

def _external_meraki_event_id(raw_event: dict) -> str:
    fingerprint = f"{raw_event['eventType']}:{raw_event['ts']}:{raw_event.get('clientMac') or raw_event.get('clientIp', '')}:{json.dumps(raw_event, sort_keys=True)}"
    return hashlib.sha256(fingerprint.encode()).hexdigest()

def ingest_meraki_events(events: list[dict]) -> dict:
    persisted = 0
    skipped = 0
    normalized_events = []

    for event in events:
        try:
            normalized = normalize_meraki_event(event)
            external_event_id = _external_meraki_event_id(event)
        except (KeyError, TypeError, ValueError):
            skipped += 1
            continue

        if security_event_exists("meraki", external_event_id):
            continue

        # MAC first; an unknown MAC (or none, as on TLS alerts) falls back to whoever held the IP via DHCP
        device = get_device_by_mac(normalized["client_mac"]) if normalized["client_mac"] else None
        client_ip = normalized["client_ip"] or normalized["src_ip"]
        if not device and client_ip:
            device = get_device_by_ip_at_time(client_ip, normalized["event_time"])

        raw_event = insert_security_event(
            source="meraki",
            external_event_id=external_event_id,
            occurred_at=normalized["event_time"],
            event_type=normalized["action"],
            hostname=device.hostname if device else None,
            payload=event,
        )

        normalized_event = insert_normalized_event(
            raw_event_id=raw_event.id,
            source="meraki",
            category=normalized["category"],
            action=normalized["action"],
            outcome=normalized["outcome"],
            identity_id=device.primary_identity_id if device else None,
            device_id=device.id if device else None,
            hostname=device.hostname if device else None,
            src_ip=normalized["src_ip"],
            dst_ip=normalized["dst_ip"],
            severity="low",
            attributes=normalized.get("attributes", {}),
            event_time=normalized["event_time"],
        )
        normalized_events.append(normalized_event)
        persisted += 1

    return {"fetched": len(events), "persisted": persisted, "skipped": skipped, "normalized_events": normalized_events}

class MerakiSyslogConnector:
    source = "meraki"

    def fetch(self, cursor: str | None) -> EventBatch:
        params = {"cursor": cursor, "limit": PAGE_SIZE} if cursor else {"limit": PAGE_SIZE}
        response = requests.get(f"{SIMULATOR_URL}/sim/meraki/syslog", params=params, timeout=10)
        response.raise_for_status()
        data = response.json()
        return {"events": data["lines"], "next_cursor": data["next_cursor"]}

def ingest_meraki_syslog_lines(lines: list[str]) -> dict:
    persisted = 0
    skipped = 0
    normalized_events = []

    for line in lines:
        try:
            normalized = normalize_meraki_syslog_line(line)
        except (KeyError, TypeError, ValueError):
            skipped += 1
            continue

        external_event_id = hashlib.sha256(line.encode()).hexdigest()
        if security_event_exists("meraki", external_event_id):
            continue

        device = get_device_by_mac(normalized["mac"]) or get_device_by_ip_at_time(normalized["src_ip"], normalized["event_time"])
        attributes = normalized["attributes"]
        attributes["ti_match"] = not attributes["dst_internal"] and is_known_malicious_ip(normalized["dst_ip"])

        raw_event = insert_security_event(
            source="meraki",
            external_event_id=external_event_id,
            occurred_at=normalized["event_time"],
            event_type=normalized["event_type"],
            hostname=device.hostname if device else None,
            payload={"syslog": line},
        )

        normalized_event = insert_normalized_event(
            raw_event_id=raw_event.id,
            source="meraki",
            category=normalized["category"],
            action=normalized["action"],
            outcome=normalized["outcome"],
            identity_id=device.primary_identity_id if device else None,
            device_id=device.id if device else None,
            hostname=device.hostname if device else None,
            src_ip=normalized["src_ip"],
            dst_ip=normalized["dst_ip"],
            severity="low",
            attributes=attributes,
            event_time=normalized["event_time"],
        )
        normalized_events.append(normalized_event)
        persisted += 1

    return {"fetched": len(lines), "persisted": persisted, "skipped": skipped, "normalized_events": normalized_events}

def sync_ad_inventory():
    response = requests.get(f"{SIMULATOR_URL}/sim/ad/inventory", timeout=10)
    response.raise_for_status()
    data = response.json()

    for identity in data["identities"]:
        upsert_identity(identity["external_id"], identity["username"], identity["display_name"])
    for device in data["devices"]:
        primary_identity_id = device.get("primary_identity_id")
        identity = get_identity_by_external_id(primary_identity_id) if primary_identity_id else None
        upsert_device(device["external_id"], device["hostname"], device["device_type"], mac_address=device.get("mac_address"), primary_identity_id=identity.id if identity else None)
    for lease in data.get("leases", []):
        upsert_dhcp_lease(lease["mac"], lease["ip"], datetime.fromisoformat(lease["leased_at"]), datetime.fromisoformat(lease["expires_at"]))

    return {"identities": len(data["identities"]), "devices": len(data["devices"])}
