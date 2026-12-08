from fastapi import FastAPI, HTTPException, Header, Depends
from ipaddress import ip_address
from pydantic import BaseModel, Field
import requests
import secrets
from datetime import datetime, timezone
from database import get_user_by_username, engine, get_user_by_id, get_or_create_source, upsert_indicator, insert_observation, list_indicators, list_indicator_findings, get_indicator_by_id, get_observations_for_indicator, get_observations_with_source_reliability, update_indicator_risk_score, insert_security_event, find_indicator, insert_match, create_alert, get_normalized_event_detail, list_alerts, get_alert_by_id, update_alert_status, update_alert_assignee, get_or_create_relationship, get_relationships_for_indicator, insert_audit_log, list_audit_logs, list_sources, update_source_last_success, get_match_by_id, list_users, count_indicators, count_open_alerts, list_rules, get_rule_with_deployments, create_rule, update_rule, toggle_rule_deployment, list_distinct_mitre_tactics, list_distinct_risk_scenarios
from database import list_connector_status, overall_health, set_connector_enabled, list_findings, update_finding, count_findings_to_triage, resolve_incident_findings, ingestion_buckets, indicator_coverage
from database import get_or_create_rule_deployment, list_incidents, incident_severities, get_incident_detail, update_incident_status, update_incident_assignee, list_unlinked_findings, list_normalized_events
from normalization import normalize_ip, normalize_domain, normalize_url, normalize_hash, normalize_cidr
from scoring import score_observations, severity_for_score

SCORE_VERSION = 1
from auth import hash_password, verify_password, create_access_token, get_user_id_from_token
from models import User
from sqlmodel import Session, select
import json
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from config import ORG_NAME, SIMULATED_ENVIRONMENT
from config import CLIENT_API_KEY, ABUSEIPDB_API_KEY, ABUSEIPDB_URL, THREATFOX_API_KEY, THREATFOX_URL, URLHAUS_API_KEY, URLHAUS_URL

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class IPRequest(BaseModel):
    ip: str

class IPIntelResponse(BaseModel):
    ip: str = Field(alias="ipAddress")
    abuse_score: int = Field(alias="abuseConfidenceScore", ge=0,le=100)
    total_reports: int = Field(alias="totalReports", ge=0)
    country: str | None = Field(default=None, alias="countryCode")
    isp: str | None = None

class UserRegister(BaseModel):
    username: str
    email: str
    password: str

class UserLogin(BaseModel):
    username: str
    password: str

class IndicatorOut(BaseModel):
    id: int
    type: str
    canonical_value: str
    risk_score: int | None
    severity: str
    first_seen: datetime
    last_seen: datetime

class ObservationOut(BaseModel):
    source: str
    verdict: str
    confidence: float | None
    observed_at: datetime | None

class IndicatorDetailOut(IndicatorOut):
    observations: list[ObservationOut]

class IndicatorFindingOut(BaseModel):
    id: int
    type: str
    canonical_value: str
    risk_score: int | None
    severity: str
    first_seen: datetime
    last_seen: datetime
    latest_source: str | None
    latest_verdict: str | None
    latest_confidence: float | None

class RelationshipOut(BaseModel):
    direction: str
    relation_type: str
    related_indicator_id: int
    related_indicator_type: str
    related_indicator_value: str

class EventIn(BaseModel):
    source: str
    external_event_id: str
    occurred_at: datetime
    event_type: str
    hostname: str | None = None
    destination_ip: str | None = None
    destination_port: int | None = None
    process_name: str | None = None

class SecurityEventOut(BaseModel):
    id: int
    source: str
    external_event_id: str
    occurred_at: datetime
    received_at: datetime
    event_type: str
    hostname: str | None
    payload: dict

class AlertOut(BaseModel):
    id: int
    match_id: int
    severity: str
    status: str
    assigned_user_id: int | None
    created_at: datetime
    updated_at: datetime

class AlertUpdate(BaseModel):
    status: str | None = None
    assigned_user_id: int | None = None

class AuditLogOut(BaseModel):
    id: int
    actor_id: int | None
    action: str
    resource_type: str
    resource_id: int
    occurred_at: datetime
    details: dict | None

class UserOut(BaseModel):
    id: int
    username: str
    role: str

class StatsOut(BaseModel):
    indicators_count: int
    sources_count: int
    open_alerts_count: int | None
    open_findings_count: int | None

class CoverageOut(BaseModel):
    countries: dict[str, int]
    ip_indicators: int
    geolocated: int

class ConfigOut(BaseModel):
    org_name: str
    simulated: bool

class IngestionBucketOut(BaseModel):
    hour: datetime
    counts: dict[str, int]

class IngestionOut(BaseModel):
    hours: int
    buckets: list[IngestionBucketOut]
    total: int
    last_event_at: datetime | None

class AlertDetailOut(BaseModel):
    id: int
    match_id: int
    event_id: int
    indicator_id: int
    severity: str
    status: str
    assigned_user_id: int | None
    created_at: datetime
    updated_at: datetime

class SourceOut(BaseModel):
    id: int
    name: str
    enabled: bool
    reliability_weight: float
    last_success_at: datetime | None

class RuleDeploymentOut(BaseModel):
    id: int
    rule_id: str
    source: str
    technology: str
    enabled: bool
    deployed_at: datetime

class RuleOut(BaseModel):
    rule_id: str
    version: int
    title: str
    logsource: dict
    selections: dict
    condition: dict
    severity: str
    enabled: bool
    mitre_tactics: list[str]
    risk_scenario: str | None

class RuleDetailOut(RuleOut):
    deployments: list[RuleDeploymentOut]

class RuleCreate(BaseModel):
    rule_id: str
    title: str
    logsource: dict
    selections: dict
    condition: dict
    severity: str
    mitre_tactics: list[str] = []
    risk_scenario: str | None = None

class RuleUpdate(BaseModel):
    title: str | None = None
    logsource: dict | None = None
    selections: dict | None = None
    condition: dict | None = None
    severity: str | None = None
    enabled: bool | None = None
    mitre_tactics: list[str] | None = None
    risk_scenario: str | None = None

class RuleDeploymentUpdate(BaseModel):
    enabled: bool

class ConnectorOut(BaseModel):
    source: str
    name: str
    enabled: bool
    last_polled_at: datetime | None
    last_success_at: datetime | None
    consecutive_failures: int
    last_event_at: datetime | None
    lag_seconds: int | None
    health: str

class ConnectorsOut(BaseModel):
    overall: str
    connectors: list[ConnectorOut]

class ConnectorUpdate(BaseModel):
    enabled: bool

class FindingOut(BaseModel):
    id: int
    rule_id: str
    rule_version: int
    severity: str
    identity_id: int | None
    device_id: int | None
    src_ip: str | None
    hostname: str | None
    evidence_event_ids: list
    explanation: str
    occurred_at: datetime
    status: str
    assigned_user_id: int | None
    rule_title: str | None = None
    incident_id: int | None = None
    username: str | None = None

class FindingUpdate(BaseModel):
    status: str | None = None
    assigned_user_id: int | None = None

class IncidentOut(BaseModel):
    id: int
    status: str
    risk_score: int | None
    title: str
    first_seen: datetime
    last_seen: datetime
    assigned_user_id: int | None
    severity: str | None = None

class IncidentDetailOut(BaseModel):
    incident: IncidentOut
    findings: list[FindingOut]

class IncidentUpdate(BaseModel):
    status: str | None = None
    assigned_user_id: int | None = None

class EventOut(BaseModel):
    id: int
    source: str
    category: str
    action: str
    outcome: str
    identity_id: int | None
    device_id: int | None
    hostname: str | None
    src_ip: str | None
    dst_ip: str | None
    severity: str
    finding_id: int | None
    event_time: datetime

class RawEventOut(BaseModel):
    source: str
    event_type: str
    payload: dict

class EventDetailOut(EventOut):
    attributes: dict
    raw: RawEventOut

bearer_scheme = HTTPBearer()
def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)):
    token = credentials.credentials
    user_id = get_user_id_from_token(token)
    cur_user = get_user_by_id(user_id)
    if not cur_user:
        raise HTTPException(status_code=401, detail="user doesn't exist")
    return cur_user

ROLE_RANKS = {"viewer": 0, "analyst": 1, "admin": 2}

def require_role(minimum_role: str):
    def dependency(current_user = Depends(get_current_user)):
        if ROLE_RANKS.get(current_user.role, -1) < ROLE_RANKS[minimum_role]:
            raise HTTPException(status_code=403, detail="insufficient role")
        return current_user
    return dependency

def verify_api_key(x_api_key : str = Header(default=None)):
    if not x_api_key or not secrets.compare_digest(x_api_key, CLIENT_API_KEY):
        raise HTTPException(status_code=401, detail="Invalid API key")
    return True

def check_abuseipdb(ip: str):
    try:
        address = ip_address(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="invalid ip address")

    if not address.is_global:
        raise HTTPException(status_code=400, detail="only global ip addresses can be checked")

    headers = {
        "Key": ABUSEIPDB_API_KEY,
        "Accept": "application/json"
    }

    param = {
        "ipAddress": str(address),
        "maxAgeInDays": 90
    }

    try:
        response = requests.get(url=ABUSEIPDB_URL, headers=headers, params=param, timeout=10)
        response.raise_for_status()

    except requests.exceptions.Timeout:
        raise HTTPException(status_code=504, detail="AbuseIPDB request timed out")
    except requests.exceptions.HTTPError as e:
        print(e.response.status_code)
        #This is actually for the fastAPI service not authenticating
        if e.response.status_code == 401:
            #remember this is for a client and is a bad gateway error
            raise HTTPException(status_code=502, detail="AbuseIPDB authentication failed")
        else:
            raise HTTPException(status_code=502, detail="Threat Inteligence Provider error")
    except requests.exceptions.ConnectionError:
        raise HTTPException(status_code=502, detail="Unable to connect to AbuseIPDB")

    try:
        data = response.json()
        data = data["data"]
    except (requests.exceptions.JSONDecodeError, KeyError):
        raise HTTPException(status_code=502, detail="Invalid JSON response from AbuseIPDB")

    if not isinstance(data, dict):
        raise HTTPException(status_code=502, detail="Unexcepted response format from AbuseIPDB")

    # output = {}
    # output["ip"] = data["ipAddress"]
    # output["abuse_score"] = data["abuseConfidenceScore"]
    # output["total_reports"] = data["totalReports"]
    # output["country"] = data["countryCode"]
    # output["isp"] = data.get("isp", "Unknown")

    return data

def map_abuseipdb_observation(ip: str, data: dict):
    total_reports = data["totalReports"]
    abuse_score = data["abuseConfidenceScore"]

    if total_reports == 0:
        verdict = "unknown"
    elif data.get("isWhitelisted"):
        verdict = "benign"
    elif abuse_score >= 50:
        verdict = "malicious"
    elif abuse_score > 0:
        verdict = "suspicious"
    else:
        verdict = "benign"

    confidence = abuse_score / 100

    last_reported_at = data.get("lastReportedAt")
    if last_reported_at:
        observed_at = datetime.fromisoformat(last_reported_at)
        fingerprint = f"{ip}:{last_reported_at}"
    else:
        observed_at = None
        fingerprint = f"{ip}:{datetime.now(timezone.utc).date()}"

    return verdict, confidence, observed_at, fingerprint

def persist_abuseipdb_observation(ip: str, data: dict):
    verdict, confidence, observed_at, fingerprint = map_abuseipdb_observation(ip, data)
    type_, canonical_value = normalize_ip(ip)

    source = get_or_create_source("abuseipdb")
    indicator = upsert_indicator(type_, canonical_value, datetime.now(timezone.utc))

    observation = insert_observation(
        indicator.id,
        source.id,
        fingerprint,
        verdict,
        confidence=confidence,
        observed_at=observed_at,
        evidence_metadata=data,
    )
    recompute_indicator_risk_score(indicator.id)
    return observation

def fetch_threatfox_iocs(days: int = 1):
    headers = {
        "Auth-Key": THREATFOX_API_KEY
    }

    body = {
        "query": "get_iocs",
        "days": days
    }

    try:
        response = requests.post(url=THREATFOX_URL, headers=headers, json=body, timeout=10)
        response.raise_for_status()

    except requests.exceptions.Timeout:
        raise HTTPException(status_code=504, detail="ThreatFox request timed out")
    except requests.exceptions.HTTPError as e:
        if e.response.status_code == 401:
            raise HTTPException(status_code=502, detail="ThreatFox authentication failed")
        else:
            raise HTTPException(status_code=502, detail="Threat Inteligence Provider error")
    except requests.exceptions.ConnectionError:
        raise HTTPException(status_code=502, detail="Unable to connect to ThreatFox")

    try:
        data = response.json()
        data = data["data"]
    except (requests.exceptions.JSONDecodeError, KeyError):
        raise HTTPException(status_code=502, detail="Invalid JSON response from ThreatFox")

    if not isinstance(data, list):
        raise HTTPException(status_code=502, detail="Unexcepted response format from ThreatFox")

    return data

def map_threatfox_observation(ioc: dict):
    if ioc["ioc_type"] == "ip:port":
        ip, _, port = ioc["ioc"].rpartition(":")
        type_, canonical_value = normalize_ip(ip)
    else:
        type_, canonical_value = "domain", normalize_domain(ioc["ioc"])

    verdict = "malicious"
    confidence = ioc["confidence_level"] / 100

    seen_at = ioc["last_seen"] or ioc["first_seen"]
    observed_at = datetime.strptime(seen_at, "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc)

    fingerprint = ioc["id"]

    return type_, canonical_value, verdict, confidence, observed_at, fingerprint

def persist_threatfox_observation(ioc: dict):
    type_, canonical_value, verdict, confidence, observed_at, fingerprint = map_threatfox_observation(ioc)

    source = get_or_create_source("threatfox")
    indicator = upsert_indicator(type_, canonical_value, datetime.now(timezone.utc))

    observation = insert_observation(
        indicator.id,
        source.id,
        fingerprint,
        verdict,
        confidence=confidence,
        observed_at=observed_at,
        evidence_metadata=ioc,
    )
    recompute_indicator_risk_score(indicator.id)
    return observation

def ingest_threatfox_iocs(iocs: list[dict]):
    persisted = 0
    skipped = 0

    for ioc in iocs:
        if ioc["ioc_type"] not in ("domain", "ip:port"):
            continue

        try:
            persist_threatfox_observation(ioc)
            persisted += 1
        except ValueError:
            skipped += 1

    source = get_or_create_source("threatfox")
    update_source_last_success(source.id)

    return {"fetched": len(iocs), "persisted": persisted, "skipped": skipped}

def fetch_urlhaus_urls(limit: int = 100):
    headers = {
        "Auth-Key": URLHAUS_API_KEY
    }

    try:
        response = requests.get(url=f"{URLHAUS_URL}limit/{limit}/", headers=headers, timeout=10)
        response.raise_for_status()

    except requests.exceptions.Timeout:
        raise HTTPException(status_code=504, detail="URLhaus request timed out")
    except requests.exceptions.HTTPError as e:
        if e.response.status_code == 401:
            raise HTTPException(status_code=502, detail="URLhaus authentication failed")
        else:
            raise HTTPException(status_code=502, detail="Threat Inteligence Provider error")
    except requests.exceptions.ConnectionError:
        raise HTTPException(status_code=502, detail="Unable to connect to URLhaus")

    try:
        data = response.json()
        data = data["urls"]
    except (requests.exceptions.JSONDecodeError, KeyError):
        raise HTTPException(status_code=502, detail="Invalid JSON response from URLhaus")

    if not isinstance(data, list):
        raise HTTPException(status_code=502, detail="Unexcepted response format from URLhaus")

    return data

def map_urlhaus_observation(entry: dict):
    type_, canonical_value = normalize_url(entry["url"])

    verdict = "malicious"
    confidence = 1.0

    observed_at = datetime.strptime(entry["date_added"], "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc)
    fingerprint = str(entry["id"])

    return type_, canonical_value, verdict, confidence, observed_at, fingerprint

def persist_urlhaus_observation(entry: dict):
    type_, canonical_value, verdict, confidence, observed_at, fingerprint = map_urlhaus_observation(entry)

    source = get_or_create_source("urlhaus")
    indicator = upsert_indicator(type_, canonical_value, datetime.now(timezone.utc))

    observation = insert_observation(
        indicator.id,
        source.id,
        fingerprint,
        verdict,
        confidence=confidence,
        observed_at=observed_at,
        evidence_metadata=entry,
    )
    recompute_indicator_risk_score(indicator.id)
    link_url_to_host(indicator.id, entry.get("host"), observation.id)
    return observation

def link_url_to_host(url_indicator_id: int, host: str | None, observation_id: int):
    if not host:
        return

    try:
        host_type, host_value = normalize_ip(host)
    except ValueError:
        host_type, host_value = "domain", normalize_domain(host)

    host_indicator = upsert_indicator(host_type, host_value, datetime.now(timezone.utc))
    get_or_create_relationship(url_indicator_id, host_indicator.id, "hosted_on", observation_id)

def ingest_urlhaus_urls(entries: list[dict]):
    persisted = 0
    skipped = 0

    for entry in entries:
        try:
            persist_urlhaus_observation(entry)
            persisted += 1
        except ValueError:
            skipped += 1

    source = get_or_create_source("urlhaus")
    update_source_last_success(source.id)

    return {"fetched": len(entries), "persisted": persisted, "skipped": skipped}

def fetch_abuseipdb_blacklist():
    headers = {
        "Key": ABUSEIPDB_API_KEY,
        "Accept": "application/json",
    }

    try:
        response = requests.get(url="https://api.abuseipdb.com/api/v2/blacklist", headers=headers, timeout=10)
        response.raise_for_status()

    except requests.exceptions.Timeout:
        raise HTTPException(status_code=504, detail="AbuseIPDB request timed out")
    except requests.exceptions.HTTPError as e:
        if e.response.status_code == 401:
            raise HTTPException(status_code=502, detail="AbuseIPDB authentication failed")
        else:
            raise HTTPException(status_code=502, detail="Threat Inteligence Provider error")
    except requests.exceptions.ConnectionError:
        raise HTTPException(status_code=502, detail="Unable to connect to AbuseIPDB")

    try:
        data = response.json()
        data = data["data"]
    except (requests.exceptions.JSONDecodeError, KeyError):
        raise HTTPException(status_code=502, detail="Invalid JSON response from AbuseIPDB")

    if not isinstance(data, list):
        raise HTTPException(status_code=502, detail="Unexcepted response format from AbuseIPDB")

    return data

def map_abuseipdb_blacklist_entry(entry: dict):
    type_, canonical_value = normalize_ip(entry["ipAddress"])

    score = entry["abuseConfidenceScore"]
    if score >= 75:
        verdict = "malicious"
    elif score >= 25:
        verdict = "suspicious"
    else:
        verdict = None

    confidence = score / 100
    observed_at = datetime.fromisoformat(entry["lastReportedAt"])
    fingerprint = f"{entry['ipAddress']}:{entry['lastReportedAt']}"

    return type_, canonical_value, verdict, confidence, observed_at, fingerprint

def persist_abuseipdb_blacklist_entry(entry: dict):
    type_, canonical_value, verdict, confidence, observed_at, fingerprint = map_abuseipdb_blacklist_entry(entry)

    if verdict is None:
        raise ValueError("abuse confidence score too low to persist")

    source = get_or_create_source("abuseipdb")
    indicator = upsert_indicator(type_, canonical_value, datetime.now(timezone.utc))

    observation = insert_observation(
        indicator.id,
        source.id,
        fingerprint,
        verdict,
        confidence=confidence,
        observed_at=observed_at,
        evidence_metadata=entry,
    )
    recompute_indicator_risk_score(indicator.id)
    return observation

def ingest_abuseipdb_blacklist(entries: list[dict]):
    persisted = 0
    skipped = 0

    for entry in entries:
        try:
            persist_abuseipdb_blacklist_entry(entry)
            persisted += 1
        except ValueError:
            skipped += 1

    source = get_or_create_source("abuseipdb")
    update_source_last_success(source.id)

    return {"fetched": len(entries), "persisted": persisted, "skipped": skipped}

def fetch_malwarebazaar_recent():
    headers = {
        "Auth-Key": THREATFOX_API_KEY,
    }
    body = {
        "query": "get_recent",
        "selector": "time",
    }

    try:
        response = requests.post(url="https://mb-api.abuse.ch/api/v1/", headers=headers, data=body, timeout=10)
        response.raise_for_status()

    except requests.exceptions.Timeout:
        raise HTTPException(status_code=504, detail="MalwareBazaar request timed out")
    except requests.exceptions.HTTPError as e:
        if e.response.status_code == 401:
            raise HTTPException(status_code=502, detail="MalwareBazaar authentication failed")
        else:
            raise HTTPException(status_code=502, detail="Threat Inteligence Provider error")
    except requests.exceptions.ConnectionError:
        raise HTTPException(status_code=502, detail="Unable to connect to MalwareBazaar")

    try:
        data = response.json()
        data = data["data"]
    except (requests.exceptions.JSONDecodeError, KeyError):
        raise HTTPException(status_code=502, detail="Invalid JSON response from MalwareBazaar")

    if not isinstance(data, list):
        raise HTTPException(status_code=502, detail="Unexcepted response format from MalwareBazaar")

    return data

def map_malwarebazaar_entry(entry: dict):
    type_, canonical_value = normalize_hash(entry["sha256_hash"])

    verdict = "malicious"
    confidence = 1.0
    observed_at = datetime.strptime(entry["first_seen"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    fingerprint = entry["sha256_hash"]

    return type_, canonical_value, verdict, confidence, observed_at, fingerprint

def persist_malwarebazaar_observation(entry: dict):
    type_, canonical_value, verdict, confidence, observed_at, fingerprint = map_malwarebazaar_entry(entry)

    source = get_or_create_source("malwarebazaar")
    indicator = upsert_indicator(type_, canonical_value, datetime.now(timezone.utc))

    observation = insert_observation(
        indicator.id,
        source.id,
        fingerprint,
        verdict,
        confidence=confidence,
        observed_at=observed_at,
        evidence_metadata=entry,
    )
    recompute_indicator_risk_score(indicator.id)
    return observation

def ingest_malwarebazaar_entries(entries: list[dict]):
    persisted = 0
    skipped = 0

    for entry in entries:
        try:
            persist_malwarebazaar_observation(entry)
            persisted += 1
        except (ValueError, KeyError):
            skipped += 1

    source = get_or_create_source("malwarebazaar")
    update_source_last_success(source.id)

    return {"fetched": len(entries), "persisted": persisted, "skipped": skipped}

def fetch_spamhaus_drop():
    entries = []
    for url in ("https://www.spamhaus.org/drop/drop.txt", "https://www.spamhaus.org/drop/edrop.txt"):
        try:
            response = requests.get(url=url, timeout=10)
            response.raise_for_status()
        except requests.exceptions.Timeout:
            raise HTTPException(status_code=504, detail="Spamhaus request timed out")
        except requests.exceptions.HTTPError:
            raise HTTPException(status_code=502, detail="Threat Inteligence Provider error")
        except requests.exceptions.ConnectionError:
            raise HTTPException(status_code=502, detail="Unable to connect to Spamhaus")

        for line in response.text.splitlines():
            line = line.split(";", 1)[0].strip()
            if line:
                entries.append(line)

    return entries

def map_spamhaus_entry(line: str):
    type_, canonical_value = normalize_cidr(line)

    verdict = "malicious"
    confidence = 1.0
    observed_at = datetime.now(timezone.utc)
    fingerprint = canonical_value

    return type_, canonical_value, verdict, confidence, observed_at, fingerprint

def persist_spamhaus_observation(line: str):
    type_, canonical_value, verdict, confidence, observed_at, fingerprint = map_spamhaus_entry(line)

    source = get_or_create_source("spamhaus")
    indicator = upsert_indicator(type_, canonical_value, datetime.now(timezone.utc))

    observation = insert_observation(
        indicator.id,
        source.id,
        fingerprint,
        verdict,
        confidence=confidence,
        observed_at=observed_at,
        evidence_metadata={"line": line},
    )
    recompute_indicator_risk_score(indicator.id)
    return observation

def ingest_spamhaus_entries(entries: list[str]):
    persisted = 0
    skipped = 0

    for line in entries:
        try:
            persist_spamhaus_observation(line)
            persisted += 1
        except ValueError:
            skipped += 1

    source = get_or_create_source("spamhaus")
    update_source_last_success(source.id)

    return {"fetched": len(entries), "persisted": persisted, "skipped": skipped}

def recompute_indicator_risk_score(indicator_id: int):
    rows = get_observations_with_source_reliability(indicator_id)
    now = datetime.now(timezone.utc)

    scoring_inputs = [
        {
            "source_id": observation.source_id,
            "verdict": observation.verdict,
            "confidence": observation.confidence,
            "reliability_weight": reliability_weight,
            "age_days": (now - (observation.observed_at or observation.ingested_at)).days,
        }
        for observation, reliability_weight in rows
    ]

    risk_score = score_observations(scoring_inputs)
    return update_indicator_risk_score(indicator_id, risk_score=risk_score, score_version=SCORE_VERSION)

def process_security_event(source: str, external_event_id: str, occurred_at, event_type: str, hostname: str | None, payload: dict):
    event = insert_security_event(source, external_event_id, occurred_at, event_type, hostname, payload)

    destination_ip = payload.get("destination_ip")
    if destination_ip:
        try:
            type_, canonical_value = normalize_ip(destination_ip)
        except ValueError:
            return event

        indicator = find_indicator(type_, canonical_value)
        if indicator and indicator.risk_score is not None:
            match = insert_match(event.id, indicator.id, "destination_ip", risk_snapshot=indicator.risk_score)
            severity = severity_for_score(indicator.risk_score)
            create_alert(match.id, severity=severity)

    return event

def change_alert_status(alert_id: int, new_status: str, actor_id: int | None):
    alert = get_alert_by_id(alert_id)
    old_status = alert.status

    updated = update_alert_status(alert_id, status=new_status)
    insert_audit_log(actor_id, "alert.status_changed", "alert", alert_id, details={"from": old_status, "to": new_status})
    return updated

def assign_alert(alert_id: int, assigned_user_id: int | None, actor_id: int | None):
    alert = get_alert_by_id(alert_id)
    old_assignee = alert.assigned_user_id

    updated = update_alert_assignee(alert_id, assigned_user_id=assigned_user_id)
    insert_audit_log(actor_id, "alert.reassigned", "alert", alert_id, details={"from": old_assignee, "to": assigned_user_id})
    return updated

@app.get("/")
def home():
    return {"message" : "threat inteligence platform is running"}

@app.get("/analyze/{ip}")
def analyze_ip(ip: str):
    try:
        address = ip_address(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="invalid IP address")

    return {
        "ip": str(address),
        "version" : address.version,
        "is_private": address.is_private,
        "is_global":address.is_global
    }


@app.post("/analyze")
def analyze_ip_post(ip : IPRequest):
    try:
        address = ip_address(ip.ip)
    except ValueError:
        raise HTTPException(status_code=400, detail= "invalid IP address")

    return {
        "ip": str(address),
        "version" : address.version,
        "is_private": address.is_private,
        "is_global":address.is_global
        }


@app.get("/intel/{ip}", response_model=IPIntelResponse, response_model_by_alias=True) #remember True v False distinction
def get_ip_intel(ip : str, current_user = Depends(require_role("analyst"))):
    data = check_abuseipdb(ip=ip)
    persist_abuseipdb_observation(ip, data)
    return data

@app.get("/indicators", response_model=list[IndicatorOut])
def search_indicators(type: str | None = None, q: str | None = None, limit: int = 50, offset: int = 0, current_user = Depends(require_role("viewer"))):
    limit = min(limit, 100)
    indicators = list_indicators(type=type, q=q, limit=limit, offset=offset)
    return [
        IndicatorOut(
            id=i.id,
            type=i.type,
            canonical_value=i.canonical_value,
            risk_score=i.risk_score,
            severity=severity_for_score(i.risk_score),
            first_seen=i.first_seen,
            last_seen=i.last_seen,
        )
        for i in indicators
    ]

@app.get("/sources", response_model=list[SourceOut])
def get_sources(current_user = Depends(require_role("viewer"))):
    return list_sources()

@app.get("/rules", response_model=list[RuleOut])
def get_rules(severity: str | None = None, mitre_tactic: str | None = None, risk_scenario: str | None = None, source: str | None = None, current_user = Depends(require_role("analyst"))):
    return list_rules(severity=severity, mitre_tactic=mitre_tactic, risk_scenario=risk_scenario, source=source)

@app.get("/rules/{rule_id}", response_model=RuleDetailOut)
def get_rule_detail(rule_id: str, current_user = Depends(require_role("analyst"))):
    result = get_rule_with_deployments(rule_id)
    if not result:
        raise HTTPException(status_code=404, detail="rule not found")

    rule, deployments = result
    return RuleDetailOut(
        rule_id=rule.rule_id, version=rule.version, title=rule.title, logsource=rule.logsource,
        selections=rule.selections, condition=rule.condition, severity=rule.severity, enabled=rule.enabled,
        mitre_tactics=rule.mitre_tactics, risk_scenario=rule.risk_scenario,
        deployments=[
            RuleDeploymentOut(id=d.id, rule_id=d.rule_id, source=d.source, technology=d.technology, enabled=d.enabled, deployed_at=d.deployed_at)
            for d in deployments
        ],
    )

@app.post("/rules", response_model=RuleOut)
def post_rule(rule: RuleCreate, current_user = Depends(require_role("admin"))):
    try:
        created = create_rule(rule.model_dump())
    except ValueError:
        raise HTTPException(status_code=409, detail="rule_id already exists")
    if rule.logsource.get("category") == "authentication":
        get_or_create_rule_deployment(created.rule_id, "ad", "windows_security_log")
    insert_audit_log(current_user.id, "rule.created", "rule", created.id, details={"rule_id": created.rule_id})
    return created

@app.patch("/rules/{rule_id}", response_model=RuleOut)
def patch_rule(rule_id: str, update: RuleUpdate, current_user = Depends(require_role("admin"))):
    changes = update.model_dump(exclude_unset=True)
    try:
        updated = update_rule(rule_id, changes)
    except ValueError:
        raise HTTPException(status_code=404, detail="rule not found")
    insert_audit_log(current_user.id, "rule.updated", "rule", updated.id, details={"rule_id": rule_id, "changes": changes})
    return updated

@app.patch("/rules/{rule_id}/deployments/{deployment_id}", response_model=RuleDeploymentOut)
def patch_rule_deployment(rule_id: str, deployment_id: int, update: RuleDeploymentUpdate, current_user = Depends(require_role("admin"))):
    try:
        updated = toggle_rule_deployment(rule_id, deployment_id, update.enabled)
    except ValueError:
        raise HTTPException(status_code=404, detail="deployment not found for this rule")
    insert_audit_log(current_user.id, "rule_deployment.toggled", "rule_deployment", updated.id, details={"rule_id": rule_id, "enabled": update.enabled})
    return updated

@app.get("/connectors", response_model=ConnectorsOut)
def get_connectors(current_user = Depends(require_role("analyst"))):
    statuses = list_connector_status(datetime.now(timezone.utc))
    return {"overall": overall_health(statuses), "connectors": statuses}

@app.patch("/connectors/{source}", response_model=ConnectorOut)
def patch_connector(source: str, update: ConnectorUpdate, current_user = Depends(require_role("admin"))):
    try:
        state = set_connector_enabled(source, update.enabled)
    except ValueError:
        raise HTTPException(status_code=404, detail="connector not found")
    insert_audit_log(current_user.id, "connector.toggled", "connector", state.id, details={"source": source, "enabled": update.enabled})
    return next(s for s in list_connector_status(datetime.now(timezone.utc)) if s["source"] == source)

@app.get("/mitre-tactics", response_model=list[str])
def get_mitre_tactics(current_user = Depends(require_role("analyst"))):
    return list_distinct_mitre_tactics()

@app.get("/risk-scenarios", response_model=list[str])
def get_risk_scenarios(current_user = Depends(require_role("analyst"))):
    return list_distinct_risk_scenarios()

@app.get("/incidents", response_model=list[IncidentOut])
def get_incidents(status: str | None = None, severity: str | None = None, current_user = Depends(require_role("analyst"))):
    return _incidents_out(list_incidents(status=status, severity=severity))

def _incidents_out(incidents: list) -> list:
    severities = incident_severities([i.id for i in incidents])
    return [{**i.model_dump(), "severity": severities.get(i.id)} for i in incidents]

def _incident_out(incident):
    return _incidents_out([incident])[0]

@app.get("/incidents/{incident_id}", response_model=IncidentDetailOut)
def get_incident(incident_id: int, current_user = Depends(require_role("analyst"))):
    detail = get_incident_detail(incident_id)
    if not detail["incident"]:
        raise HTTPException(status_code=404, detail="incident not found")
    return {**detail, "incident": _incident_out(detail["incident"])}

def close_incident_status(incident_id: int, new_status: str, actor_id: int | None):
    existing = get_incident_detail(incident_id)["incident"]
    if not existing:
        raise ValueError(f"incident {incident_id} not found")
    old_status = existing.status

    updated = update_incident_status(incident_id, new_status)
    insert_audit_log(actor_id, "incident.status_changed", "incident", incident_id, details={"from": old_status, "to": new_status})
    if new_status == "resolved":
        resolve_incident_findings(incident_id, actor_id)
    return updated

def reassign_incident(incident_id: int, assigned_user_id: int | None, actor_id: int | None):
    existing = get_incident_detail(incident_id)["incident"]
    if not existing:
        raise ValueError(f"incident {incident_id} not found")
    old_assignee = existing.assigned_user_id

    updated = update_incident_assignee(incident_id, assigned_user_id)
    insert_audit_log(actor_id, "incident.reassigned", "incident", incident_id, details={"from": old_assignee, "to": assigned_user_id})
    return updated

@app.patch("/incidents/{incident_id}", response_model=IncidentOut)
def patch_incident(incident_id: int, update: IncidentUpdate, current_user = Depends(require_role("analyst"))):
    changes = update.model_dump(exclude_unset=True)
    if not changes:
        detail = get_incident_detail(incident_id)
        if not detail["incident"]:
            raise HTTPException(status_code=404, detail="incident not found")
        return _incident_out(detail["incident"])

    incident = None
    if "status" in changes:
        try:
            incident = close_incident_status(incident_id, changes["status"], actor_id=current_user.id)
        except ValueError as exc:
            if "not found" in str(exc):
                raise HTTPException(status_code=404, detail="incident not found")
            raise HTTPException(status_code=400, detail="invalid incident status")
    if "assigned_user_id" in changes:
        try:
            incident = reassign_incident(incident_id, changes["assigned_user_id"], actor_id=current_user.id)
        except ValueError as exc:
            if "incident" in str(exc):
                raise HTTPException(status_code=404, detail="incident not found")
            raise HTTPException(status_code=400, detail="assigned user not found")
    return _incident_out(incident)

# unlinked defaults true: the incident page's loose-findings list predates triage
@app.get("/findings", response_model=list[FindingOut])
def get_findings(status: str | None = None, unlinked: bool = True, limit: int = 50, offset: int = 0, current_user = Depends(require_role("analyst"))):
    statuses = [s for s in status.split(",") if s] if status else None
    return list_findings(statuses=statuses, unlinked=unlinked, limit=min(limit, 100), offset=offset)

@app.patch("/findings/{finding_id}", response_model=FindingOut)
def patch_finding(finding_id: int, update: FindingUpdate, current_user = Depends(require_role("analyst"))):
    changes = update.model_dump(exclude_unset=True)
    try:
        return update_finding(finding_id, current_user.id, status=changes.get("status"), assigned_user_id=changes.get("assigned_user_id"), reassign="assigned_user_id" in changes)
    except ValueError as exc:
        if str(exc) == "finding not found":
            raise HTTPException(status_code=404, detail="finding not found")
        raise HTTPException(status_code=400, detail=str(exc))

@app.get("/events", response_model=list[EventOut])
def get_events(severity: str | None = None, outcome: str | None = None, identity_id: int | None = None, source: str | None = None, q: str | None = None, ids: str | None = None, limit: int = 50, offset: int = 0, current_user = Depends(require_role("analyst"))):
    limit = min(limit, 100)
    event_ids = None
    if ids:
        try:
            event_ids = [int(i) for i in ids.split(",") if i]
        except ValueError:
            raise HTTPException(status_code=400, detail="ids must be integers")
        if len(event_ids) > 200:
            raise HTTPException(status_code=400, detail="too many ids")
    return list_normalized_events(severity=severity, outcome=outcome, identity_id=identity_id, source=source, q=q, ids=event_ids, limit=limit, offset=offset)

@app.get("/users", response_model=list[UserOut])
def get_users(current_user = Depends(require_role("analyst"))):
    return list_users()

@app.get("/stats/ingestion", response_model=IngestionOut)
def get_ingestion(hours: int = 24, current_user = Depends(require_role("analyst"))):
    if hours not in (24, 168):
        raise HTTPException(status_code=400, detail="hours must be 24 or 168")
    return ingestion_buckets(hours, datetime.now(timezone.utc))

@app.get("/stats", response_model=StatsOut)
def get_stats(current_user = Depends(require_role("viewer"))):
    is_analyst = current_user.role in ("analyst", "admin")
    return StatsOut(
        indicators_count=count_indicators(),
        sources_count=len(list_sources()),
        open_alerts_count=count_open_alerts() if is_analyst else None,
        open_findings_count=count_findings_to_triage() if is_analyst else None,
    )

@app.get("/indicators/coverage", response_model=CoverageOut)
def get_indicator_coverage(current_user = Depends(require_role("viewer"))):
    return indicator_coverage()

@app.get("/config", response_model=ConfigOut)
def get_config(current_user = Depends(require_role("viewer"))):
    return {"org_name": ORG_NAME, "simulated": SIMULATED_ENVIRONMENT}

@app.get("/indicators/findings", response_model=list[IndicatorFindingOut])
def get_indicator_findings(sort: str = "risk", since_hours: int = 168, limit: int = 10, type: str | None = None, q: str | None = None, current_user = Depends(require_role("viewer"))):
    findings = list_indicator_findings(sort=sort, since_hours=since_hours, limit=limit, type=type, q=q)
    return [
        IndicatorFindingOut(
            id=f.id,
            type=f.type,
            canonical_value=f.canonical_value,
            risk_score=f.risk_score,
            severity=severity_for_score(f.risk_score),
            first_seen=f.first_seen,
            last_seen=f.last_seen,
            latest_source=f.latest_source,
            latest_verdict=f.latest_verdict,
            latest_confidence=f.latest_confidence,
        )
        for f in findings
    ]

@app.get("/indicators/{indicator_id}", response_model=IndicatorDetailOut)
def get_indicator_detail(indicator_id: int, current_user = Depends(require_role("viewer"))):
    indicator = get_indicator_by_id(indicator_id)
    if not indicator:
        raise HTTPException(status_code=404, detail="indicator not found")

    rows = get_observations_for_indicator(indicator_id)
    observations = [
        ObservationOut(source=source_name, verdict=observation.verdict, confidence=observation.confidence, observed_at=observation.observed_at)
        for observation, source_name in rows
    ]

    return IndicatorDetailOut(
        id=indicator.id,
        type=indicator.type,
        canonical_value=indicator.canonical_value,
        risk_score=indicator.risk_score,
        severity=severity_for_score(indicator.risk_score),
        first_seen=indicator.first_seen,
        last_seen=indicator.last_seen,
        observations=observations,
    )

@app.get("/indicators/{indicator_id}/relationships", response_model=list[RelationshipOut])
def get_indicator_relationships(indicator_id: int, current_user = Depends(require_role("viewer"))):
    indicator = get_indicator_by_id(indicator_id)
    if not indicator:
        raise HTTPException(status_code=404, detail="indicator not found")

    rows = get_relationships_for_indicator(indicator_id)
    return [
        RelationshipOut(
            direction=direction,
            relation_type=relationship.relation_type,
            related_indicator_id=related.id,
            related_indicator_type=related.type,
            related_indicator_value=related.canonical_value,
        )
        for direction, relationship, related in rows
    ]

@app.post("/events", status_code=202)
def submit_event(event: EventIn, authorized: bool = Depends(verify_api_key)):
    payload = event.model_dump(mode="json")
    persisted = process_security_event(
        event.source,
        event.external_event_id,
        event.occurred_at,
        event.event_type,
        event.hostname,
        payload,
    )
    return {"id": persisted.id, "status": "accepted"}

@app.get("/events/{event_id}", response_model=EventDetailOut)
def get_event(event_id: int, current_user = Depends(require_role("analyst"))):
    event = get_normalized_event_detail(event_id)
    if not event:
        raise HTTPException(status_code=404, detail="event not found")
    return event

@app.get("/alerts", response_model=list[AlertOut])
def search_alerts(status: str | None = None, limit: int = 50, offset: int = 0, current_user = Depends(require_role("analyst"))):
    limit = min(limit, 100)
    return list_alerts(status=status, limit=limit, offset=offset)

@app.get("/alerts/{alert_id}", response_model=AlertDetailOut)
def get_alert_detail(alert_id: int, current_user = Depends(require_role("analyst"))):
    alert = get_alert_by_id(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="alert not found")

    match = get_match_by_id(alert.match_id)
    return AlertDetailOut(
        id=alert.id,
        match_id=alert.match_id,
        event_id=match.event_id,
        indicator_id=match.indicator_id,
        severity=alert.severity,
        status=alert.status,
        assigned_user_id=alert.assigned_user_id,
        created_at=alert.created_at,
        updated_at=alert.updated_at,
    )

@app.patch("/alerts/{alert_id}", response_model=AlertOut)
def patch_alert(alert_id: int, update: AlertUpdate, current_user = Depends(require_role("analyst"))):
    alert = get_alert_by_id(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="alert not found")

    if update.status is not None:
        alert = change_alert_status(alert_id, update.status, actor_id=current_user.id)
    if update.assigned_user_id is not None:
        alert = assign_alert(alert_id, update.assigned_user_id, actor_id=current_user.id)

    return alert

@app.get("/alerts/{alert_id}/audit-log", response_model=list[AuditLogOut])
def get_alert_audit_log(alert_id: int, current_user = Depends(require_role("analyst"))):
    alert = get_alert_by_id(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="alert not found")
    return list_audit_logs(resource_type="alert", resource_id=alert_id)

@app.get("/audit-logs", response_model=list[AuditLogOut])
def search_audit_logs(resource_type: str | None = None, limit: int = 50, offset: int = 0, current_user = Depends(require_role("admin"))):
    limit = min(limit, 100)
    return list_audit_logs(resource_type=resource_type, limit=limit, offset=offset)

@app.post("/register", status_code=201)
def register(user: UserRegister):
    existing_user = get_user_by_username(user.username)
    if existing_user:
        raise HTTPException(status_code=409, detail="Username already taken")


    hashed_password = hash_password(user.password)
    new_user = User(username=user.username, email=user.email, hashed_password=hashed_password)

    with Session(engine) as session:
        session.add(new_user)
        session.commit()
        session.refresh(new_user)

    return {
        "id": new_user.id,
        "username": new_user.username,
        "email": new_user.email
    }

@app.post("/login")
def login(user: UserLogin):
    login_user = get_user_by_username(user.username)
    if not login_user:
        raise HTTPException(status_code=401, detail="invalid username or password")

    login_auth = verify_password(user.password, login_user.hashed_password)
    if not login_auth:
        raise HTTPException(status_code=401, detail="invalid username or password")

    access_token  = create_access_token(login_user.id)

    return {
        "access_token": access_token,
        "token_type": "bearer"
    }

@app.get("/auth/me", response_model=UserOut)
def get_me(current_user = Depends(get_current_user)):
    return current_user
