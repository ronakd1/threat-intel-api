from sqlmodel import create_engine
from models import User, Source, Indicator, Observation, SecurityEvent, Match, Alert, Relationship, AuditLog, Identity, Device, NormalizedEvent, ConnectorState, Rule, Finding, Incident, IncidentFinding, RuleDeployment, DHCPLease
from sqlmodel import Session, select
from sqlalchemy import and_, or_, func, nullslast, text
from config import DATABASE_URL
from geoip import country_for_indicator
from datetime import datetime, timedelta, timezone
from dataclasses import dataclass
import json

engine = create_engine(DATABASE_URL)

@dataclass
class IndicatorFinding:
    id: int
    type: str
    canonical_value: str
    risk_score: int | None
    first_seen: datetime
    last_seen: datetime
    latest_source: str | None
    latest_verdict: str | None
    latest_confidence: float | None

def get_or_create_source(name: str):
    with Session(engine) as session:
        statement = select(Source).where(Source.name == name)
        source = session.exec(statement).first()
        if source:
            return source

        source = Source(name=name)
        session.add(source)
        session.commit()
        session.refresh(source)
        return source

def list_sources():
    with Session(engine) as session:
        statement = select(Source)
        return session.exec(statement).all()

def update_source_last_success(source_id: int):
    with Session(engine) as session:
        source = session.get(Source, source_id)
        source.last_success_at = datetime.now(timezone.utc)
        session.add(source)
        session.commit()
        session.refresh(source)
        return source

def upsert_indicator(type: str, canonical_value: str, now):
    with Session(engine) as session:
        statement = select(Indicator).where(Indicator.type == type, Indicator.canonical_value == canonical_value)
        indicator = session.exec(statement).first()
        if indicator:
            indicator.last_seen = now
            if indicator.country is None:
                indicator.country = country_for_indicator(type, canonical_value)
            session.add(indicator)
            session.commit()
            session.refresh(indicator)
            return indicator

        indicator = Indicator(type=type, canonical_value=canonical_value, first_seen=now, last_seen=now, country=country_for_indicator(type, canonical_value))
        session.add(indicator)
        session.commit()
        session.refresh(indicator)
        return indicator

# one-off after the geoip data first lands; new indicators get their country at upsert
def backfill_indicator_countries() -> int:
    filled = 0
    with Session(engine) as session:
        candidates = session.exec(select(Indicator).where(Indicator.country.is_(None), Indicator.type.in_(("ipv4", "ipv6", "url")))).all()
        for indicator in candidates:
            country = country_for_indicator(indicator.type, indicator.canonical_value)
            if country:
                indicator.country = country
                session.add(indicator)
                filled += 1
        session.commit()
    return filled

def indicator_coverage():
    with Session(engine) as session:
        rows = session.exec(select(Indicator.country, func.count()).where(Indicator.country.is_not(None)).group_by(Indicator.country)).all()
        is_ip = Indicator.type.in_(("ipv4", "ipv6"))
        ip_indicators = session.exec(select(func.count()).select_from(Indicator).where(is_ip)).one()
        geolocated = session.exec(select(func.count()).select_from(Indicator).where(is_ip, Indicator.country.is_not(None))).one()
    return {"countries": dict(rows), "ip_indicators": ip_indicators, "geolocated": geolocated}

def insert_observation(indicator_id: int, source_id: int, fingerprint: str, verdict: str, confidence: float | None = None, observed_at=None, expires_at=None, evidence_metadata: dict | None = None):
    with Session(engine) as session:
        statement = select(Observation).where(Observation.source_id == source_id, Observation.fingerprint == fingerprint)
        existing = session.exec(statement).first()
        if existing:
            return existing

        observation = Observation(
            indicator_id=indicator_id,
            source_id=source_id,
            fingerprint=fingerprint,
            verdict=verdict,
            confidence=confidence,
            observed_at=observed_at,
            expires_at=expires_at,
            evidence_metadata=evidence_metadata,
        )
        session.add(observation)
        session.commit()
        session.refresh(observation)
        return observation

def list_indicators(type: str | None = None, q: str | None = None, limit: int = 50, offset: int = 0):
    with Session(engine) as session:
        statement = select(Indicator)
        if type:
            statement = statement.where(Indicator.type == type)
        if q:
            statement = statement.where(Indicator.canonical_value.ilike(f"%{q}%"))
        statement = statement.offset(offset).limit(limit)
        return session.exec(statement).all()

def list_indicator_findings(sort: str, since_hours: int, limit: int = 10, type: str | None = None, q: str | None = None):
    with Session(engine) as session:
        latest_observed = (
            select(Observation.indicator_id, func.max(Observation.observed_at).label("max_observed_at"))
            .group_by(Observation.indicator_id)
            .subquery()
        )

        statement = (
            select(Indicator, Observation.verdict, Observation.confidence, Source.name)
            .join(latest_observed, latest_observed.c.indicator_id == Indicator.id, isouter=True)
            .join(
                Observation,
                (Observation.indicator_id == latest_observed.c.indicator_id)
                & (Observation.observed_at == latest_observed.c.max_observed_at),
                isouter=True,
            )
            .join(Source, Source.id == Observation.source_id, isouter=True)
        )

        if type:
            statement = statement.where(Indicator.type == type)
        if q:
            statement = statement.where(Indicator.canonical_value.ilike(f"%{q}%"))

        cutoff = datetime.now(timezone.utc) - timedelta(hours=since_hours)
        if sort == "risk":
            statement = statement.where(Indicator.last_seen >= cutoff).order_by(nullslast(Indicator.risk_score.desc()))
        else:
            statement = statement.where(Indicator.first_seen >= cutoff).order_by(Indicator.first_seen.desc())

        statement = statement.limit(limit)
        rows = session.exec(statement).all()

        return [
            IndicatorFinding(
                id=indicator.id,
                type=indicator.type,
                canonical_value=indicator.canonical_value,
                risk_score=indicator.risk_score,
                first_seen=indicator.first_seen,
                last_seen=indicator.last_seen,
                latest_source=source_name,
                latest_verdict=verdict,
                latest_confidence=confidence,
            )
            for indicator, verdict, confidence, source_name in rows
        ]

def find_indicator(type: str, canonical_value: str):
    with Session(engine) as session:
        statement = select(Indicator).where(Indicator.type == type, Indicator.canonical_value == canonical_value)
        return session.exec(statement).first()

def get_indicator_by_id(indicator_id: int):
    with Session(engine) as session:
        return session.get(Indicator, indicator_id)

def get_observations_for_indicator(indicator_id: int):
    with Session(engine) as session:
        statement = select(Observation, Source.name).join(Source, Observation.source_id == Source.id).where(Observation.indicator_id == indicator_id)
        return session.exec(statement).all()

def get_observations_with_source_reliability(indicator_id: int):
    with Session(engine) as session:
        statement = select(Observation, Source.reliability_weight).join(Source, Observation.source_id == Source.id).where(Observation.indicator_id == indicator_id)
        return session.exec(statement).all()

def update_indicator_risk_score(indicator_id: int, risk_score: int | None, score_version: int):
    with Session(engine) as session:
        indicator = session.get(Indicator, indicator_id)
        indicator.risk_score = risk_score
        indicator.score_version = score_version
        session.add(indicator)
        session.commit()
        session.refresh(indicator)
        return indicator

def security_event_exists(source: str, external_event_id: str) -> bool:
    with Session(engine) as session:
        statement = select(SecurityEvent.id).where(SecurityEvent.source == source, SecurityEvent.external_event_id == external_event_id)
        return session.exec(statement).first() is not None

def insert_security_event(source: str, external_event_id: str, occurred_at, event_type: str, hostname: str | None, payload: dict):
    with Session(engine) as session:
        statement = select(SecurityEvent).where(SecurityEvent.source == source, SecurityEvent.external_event_id == external_event_id)
        existing = session.exec(statement).first()
        if existing:
            return existing

        event = SecurityEvent(
            source=source,
            external_event_id=external_event_id,
            occurred_at=occurred_at,
            event_type=event_type,
            hostname=hostname,
            payload=payload,
        )
        session.add(event)
        session.commit()
        session.refresh(event)
        return event

def insert_match(event_id: int, indicator_id: int, matched_field: str, risk_snapshot: int | None = None):
    with Session(engine) as session:
        statement = select(Match).where(Match.event_id == event_id, Match.indicator_id == indicator_id, Match.matched_field == matched_field)
        existing = session.exec(statement).first()
        if existing:
            return existing

        match = Match(event_id=event_id, indicator_id=indicator_id, matched_field=matched_field, risk_snapshot=risk_snapshot)
        session.add(match)
        session.commit()
        session.refresh(match)
        return match

def create_alert(match_id: int, severity: str):
    with Session(engine) as session:
        statement = select(Alert).where(Alert.match_id == match_id)
        existing = session.exec(statement).first()
        if existing:
            return existing

        alert = Alert(match_id=match_id, severity=severity)
        session.add(alert)
        session.commit()
        session.refresh(alert)
        return alert

def get_event_by_id(event_id: int):
    with Session(engine) as session:
        return session.get(SecurityEvent, event_id)

def list_alerts(status: str | None = None, limit: int = 50, offset: int = 0):
    with Session(engine) as session:
        statement = select(Alert)
        if status:
            statement = statement.where(Alert.status == status)
        statement = statement.offset(offset).limit(limit)
        return session.exec(statement).all()

def get_alert_by_id(alert_id: int):
    with Session(engine) as session:
        return session.get(Alert, alert_id)

def get_match_by_id(match_id: int):
    with Session(engine) as session:
        return session.get(Match, match_id)

def update_alert_status(alert_id: int, status: str):
    with Session(engine) as session:
        alert = session.get(Alert, alert_id)
        alert.status = status
        alert.updated_at = datetime.now(timezone.utc)
        session.add(alert)
        session.commit()
        session.refresh(alert)
        return alert

def update_alert_assignee(alert_id: int, assigned_user_id: int | None):
    with Session(engine) as session:
        alert = session.get(Alert, alert_id)
        alert.assigned_user_id = assigned_user_id
        alert.updated_at = datetime.now(timezone.utc)
        session.add(alert)
        session.commit()
        session.refresh(alert)
        return alert

def get_or_create_relationship(from_indicator_id: int, to_indicator_id: int, relation_type: str, evidence_observation_id: int):
    with Session(engine) as session:
        statement = select(Relationship).where(
            Relationship.from_indicator_id == from_indicator_id,
            Relationship.to_indicator_id == to_indicator_id,
            Relationship.relation_type == relation_type,
        )
        existing = session.exec(statement).first()
        if existing:
            return existing

        relationship = Relationship(
            from_indicator_id=from_indicator_id,
            to_indicator_id=to_indicator_id,
            relation_type=relation_type,
            evidence_observation_id=evidence_observation_id,
        )
        session.add(relationship)
        session.commit()
        session.refresh(relationship)
        return relationship

def get_relationships_for_indicator(indicator_id: int):
    with Session(engine) as session:
        outgoing_statement = select(Relationship, Indicator).join(Indicator, Relationship.to_indicator_id == Indicator.id).where(Relationship.from_indicator_id == indicator_id)
        outgoing = [("outgoing", relationship, indicator) for relationship, indicator in session.exec(outgoing_statement).all()]

        incoming_statement = select(Relationship, Indicator).join(Indicator, Relationship.from_indicator_id == Indicator.id).where(Relationship.to_indicator_id == indicator_id)
        incoming = [("incoming", relationship, indicator) for relationship, indicator in session.exec(incoming_statement).all()]

        return outgoing + incoming

def insert_audit_log(actor_id: int | None, action: str, resource_type: str, resource_id: int, details: dict | None = None):
    with Session(engine) as session:
        log = AuditLog(actor_id=actor_id, action=action, resource_type=resource_type, resource_id=resource_id, details=details)
        session.add(log)
        session.commit()
        session.refresh(log)
        return log

def list_audit_logs(resource_type: str | None = None, resource_id: int | None = None, limit: int = 50, offset: int = 0):
    with Session(engine) as session:
        statement = select(AuditLog)
        if resource_type:
            statement = statement.where(AuditLog.resource_type == resource_type)
        if resource_id is not None:
            statement = statement.where(AuditLog.resource_id == resource_id)
        statement = statement.order_by(AuditLog.occurred_at.desc()).offset(offset).limit(limit)
        return session.exec(statement).all()

def get_user_by_username(username:str):
    with Session(engine) as session:
        statement = select(User).where(User.username == username)
        user = session.exec(statement).first()
        return user

def get_user_by_id(user_id: int):
    with Session(engine) as session:
        statement = select(User).where(User.id == user_id)
        user = session.exec(statement).first()
        return user

def list_users():
    with Session(engine) as session:
        statement = select(User)
        return session.exec(statement).all()

def count_indicators():
    with Session(engine) as session:
        return session.exec(select(func.count()).select_from(Indicator)).one()

def count_open_alerts():
    with Session(engine) as session:
        statement = select(func.count()).select_from(Alert).where(Alert.status == "open")
        return session.exec(statement).one()

def upsert_identity(external_id: str, username: str, display_name: str):
    with Session(engine) as session:
        statement = select(Identity).where(Identity.external_id == external_id)
        identity = session.exec(statement).first()
        if identity:
            identity.username = username
            identity.display_name = display_name
            session.add(identity)
            session.commit()
            session.refresh(identity)
            return identity

        identity = Identity(external_id=external_id, username=username, display_name=display_name)
        session.add(identity)
        session.commit()
        session.refresh(identity)
        return identity

def upsert_device(external_id: str, hostname: str, device_type: str, mac_address: str | None = None, primary_identity_id: int | None = None):
    with Session(engine) as session:
        statement = select(Device).where(Device.external_id == external_id)
        device = session.exec(statement).first()
        if device:
            device.hostname = hostname
            device.device_type = device_type
            device.mac_address = mac_address
            device.primary_identity_id = primary_identity_id
            session.add(device)
            session.commit()
            session.refresh(device)
            return device

        device = Device(external_id=external_id, hostname=hostname, device_type=device_type, mac_address=mac_address, primary_identity_id=primary_identity_id)
        session.add(device)
        session.commit()
        session.refresh(device)
        return device

def upsert_dhcp_lease(mac: str, ip: str, leased_at, expires_at):
    with Session(engine) as session:
        statement = select(DHCPLease).where(DHCPLease.mac == mac, DHCPLease.ip == ip)
        lease = session.exec(statement).first()
        if lease:
            lease.leased_at = leased_at
            lease.expires_at = expires_at
            session.add(lease)
            session.commit()
            session.refresh(lease)
            return lease

        lease = DHCPLease(mac=mac, ip=ip, leased_at=leased_at, expires_at=expires_at)
        session.add(lease)
        session.commit()
        session.refresh(lease)
        return lease

def get_device_by_hostname(hostname: str):
    with Session(engine) as session:
        statement = select(Device).where(func.lower(Device.hostname) == hostname.lower())
        return session.exec(statement).first()

def get_device_by_mac(mac_address: str):
    with Session(engine) as session:
        statement = select(Device).where(Device.mac_address == mac_address)
        return session.exec(statement).first()

def get_device_by_ip_at_time(ip: str, at_time):
    with Session(engine) as session:
        statement = select(DHCPLease).where(DHCPLease.ip == ip, DHCPLease.leased_at <= at_time, DHCPLease.expires_at >= at_time)
        lease = session.exec(statement).first()
        if not lease:
            return None
        return get_device_by_mac(lease.mac)

def get_or_create_connector_state(source: str):
    with Session(engine) as session:
        statement = select(ConnectorState).where(ConnectorState.source == source)
        state = session.exec(statement).first()
        if state:
            return state

        state = ConnectorState(source=source)
        session.add(state)
        session.commit()
        session.refresh(state)
        return state

def update_connector_cursor(source: str, cursor: str | None):
    get_or_create_connector_state(source)
    with Session(engine) as session:
        statement = select(ConnectorState).where(ConnectorState.source == source)
        state = session.exec(statement).first()
        now = datetime.now(timezone.utc)
        state.cursor = cursor
        state.last_polled_at = now
        state.last_success_at = now
        state.consecutive_failures = 0
        session.add(state)
        session.commit()
        session.refresh(state)
        return state

CONNECTOR_NAMES = {"ad": "Active Directory", "defender": "Windows Defender", "meraki": "Cisco Meraki · security events", "meraki_syslog": "Cisco Meraki · syslog"}
# both Meraki streams store source="meraki"; syslog is told apart by its event types
SYSLOG_EVENT_TYPES = ("firewall", "url")
HEALTHY_WITHIN = timedelta(minutes=3)

def record_connector_failure(source: str):
    get_or_create_connector_state(source)
    with Session(engine) as session:
        state = session.exec(select(ConnectorState).where(ConnectorState.source == source)).first()
        state.consecutive_failures += 1
        state.last_polled_at = datetime.now(timezone.utc)
        session.add(state)
        session.commit()

def set_connector_enabled(source: str, enabled: bool):
    if source not in CONNECTOR_NAMES:
        raise ValueError("connector not found")
    get_or_create_connector_state(source)
    with Session(engine) as session:
        state = session.exec(select(ConnectorState).where(ConnectorState.source == source)).first()
        state.enabled = enabled
        session.add(state)
        session.commit()
        session.refresh(state)
        return state

def _last_event_at(session, source: str):
    stored_source = "meraki" if source == "meraki_syslog" else source
    statement = select(func.max(NormalizedEvent.event_time)).where(NormalizedEvent.source == stored_source)
    if stored_source == "meraki":
        is_syslog = SecurityEvent.event_type.in_(SYSLOG_EVENT_TYPES)
        statement = statement.join(SecurityEvent, SecurityEvent.id == NormalizedEvent.raw_event_id).where(is_syslog if source == "meraki_syslog" else ~is_syslog)
    return session.exec(statement).one()

# live simulator cursors are "<epoch minute>:<index>", so how far behind now the connector reads is knowable
def _cursor_lag_seconds(cursor: str | None, now):
    if not cursor or ":" not in cursor:
        return None
    minute = cursor.split(":")[0]
    return max(0, int(now.timestamp()) - int(minute) * 60) if minute.isdigit() else None

def _connector_health(state, now) -> str:
    if not state.enabled:
        return "disabled"
    if state.consecutive_failures == 0 and state.last_success_at and now - state.last_success_at <= HEALTHY_WITHIN:
        return "healthy"
    return "degraded"

def list_connector_status(now):
    for source in CONNECTOR_NAMES:
        get_or_create_connector_state(source)
    with Session(engine) as session:
        states = {s.source: s for s in session.exec(select(ConnectorState).where(ConnectorState.source.in_(list(CONNECTOR_NAMES)))).all()}
        statuses = []
        for source, name in CONNECTOR_NAMES.items():
            state = states[source]
            statuses.append({
                "source": source,
                "name": name,
                "enabled": state.enabled,
                "last_polled_at": state.last_polled_at,
                "last_success_at": state.last_success_at,
                "consecutive_failures": state.consecutive_failures,
                "last_event_at": _last_event_at(session, source),
                "lag_seconds": _cursor_lag_seconds(state.cursor, now),
                "health": _connector_health(state, now),
            })
        return statuses

# hourly event counts per connector stream, oldest bucket first, zero-filled; the current hour is the last bucket
def ingestion_buckets(hours: int, now):
    last_hour = now.astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0)
    first_hour = last_hour - timedelta(hours=hours - 1)
    hour = func.date_trunc("hour", func.timezone("UTC", NormalizedEvent.event_time)).label("hour")
    is_syslog = SecurityEvent.event_type.in_(SYSLOG_EVENT_TYPES).label("is_syslog")
    with Session(engine) as session:
        rows = session.exec(
            select(hour, NormalizedEvent.source, is_syslog, func.count())
            .join(SecurityEvent, SecurityEvent.id == NormalizedEvent.raw_event_id)
            .where(NormalizedEvent.event_time >= first_hour, NormalizedEvent.event_time <= now)
            .group_by(hour, NormalizedEvent.source, is_syslog)
        ).all()
        last_event_at = session.exec(select(func.max(NormalizedEvent.event_time)).where(NormalizedEvent.event_time <= now)).one()

    buckets = [{"hour": first_hour + timedelta(hours=i), "counts": {source: 0 for source in CONNECTOR_NAMES}} for i in range(hours)]
    total = 0
    for bucket_hour, source, syslog, count in rows:
        stream = "meraki_syslog" if source == "meraki" and syslog else source
        index = int((bucket_hour.replace(tzinfo=timezone.utc) - first_hour).total_seconds() // 3600)
        if stream in CONNECTOR_NAMES and 0 <= index < hours:
            buckets[index]["counts"][stream] += count
            total += count
    return {"hours": hours, "buckets": buckets, "total": total, "last_event_at": last_event_at}

def overall_health(statuses: list[dict]) -> str:
    healths = {s["health"] for s in statuses}
    if "degraded" in healths:
        return "degraded"
    if healths == {"disabled"}:
        return "disabled"
    return "healthy"

def insert_normalized_event(raw_event_id: int, source: str, category: str, action: str, outcome: str, identity_id: int | None = None, device_id: int | None = None, hostname: str | None = None, src_ip: str | None = None, dst_ip: str | None = None, severity: str | None = None, attributes: dict | None = None, event_time=None):
    with Session(engine) as session:
        statement = select(NormalizedEvent).where(NormalizedEvent.raw_event_id == raw_event_id)
        existing = session.exec(statement).first()
        if existing:
            return existing

        normalized_event = NormalizedEvent(
            raw_event_id=raw_event_id,
            source=source,
            category=category,
            action=action,
            outcome=outcome,
            identity_id=identity_id,
            device_id=device_id,
            hostname=hostname,
            src_ip=src_ip,
            dst_ip=dst_ip,
            severity=severity,
            attributes=attributes or {},
            event_time=event_time,
        )
        session.add(normalized_event)
        session.commit()
        session.refresh(normalized_event)
        return normalized_event

def get_identity_by_username(username: str | None):
    if not username:
        return None
    with Session(engine) as session:
        statement = select(Identity).where(func.lower(Identity.username) == username.lower())
        return session.exec(statement).first()

def is_known_malicious_ip(ip: str) -> bool:
    with Session(engine) as session:
        statement = select(Indicator.id).where(Indicator.type.in_(("ipv4", "ipv6")), Indicator.canonical_value == ip)
        return session.exec(statement).first() is not None

def get_identity_by_external_id(external_id: str):
    with Session(engine) as session:
        statement = select(Identity).where(Identity.external_id == external_id)
        return session.exec(statement).first()

def get_or_create_rule_deployment(rule_id: str, source: str, technology: str):
    with Session(engine) as session:
        statement = select(RuleDeployment).where(
            RuleDeployment.rule_id == rule_id,
            RuleDeployment.source == source,
            RuleDeployment.technology == technology,
        )
        existing = session.exec(statement).first()
        if existing:
            return existing

        deployment = RuleDeployment(rule_id=rule_id, source=source, technology=technology)
        session.add(deployment)
        session.commit()
        session.refresh(deployment)
        return deployment

def upsert_rule(rule: dict):
    with Session(engine) as session:
        statement = select(Rule).where(Rule.rule_id == rule["rule_id"])
        existing = session.exec(statement).first()
        if existing:
            existing.title = rule["title"]
            existing.logsource = rule["logsource"]
            existing.selections = rule["selections"]
            existing.condition = rule["condition"]
            existing.severity = rule["severity"]
            existing.enabled = rule.get("enabled", True)
            existing.mitre_tactics = rule.get("mitre_tactics", [])
            existing.risk_scenario = rule.get("risk_scenario")
            session.add(existing)
            session.commit()
            session.refresh(existing)
            return existing

        new_rule = Rule(
            rule_id=rule["rule_id"],
            title=rule["title"],
            logsource=rule["logsource"],
            selections=rule["selections"],
            condition=rule["condition"],
            severity=rule["severity"],
            enabled=rule.get("enabled", True),
            mitre_tactics=rule.get("mitre_tactics", []),
            risk_scenario=rule.get("risk_scenario"),
        )
        session.add(new_rule)
        session.commit()
        session.refresh(new_rule)
        return new_rule

def list_rules(severity: str | None = None, mitre_tactic: str | None = None, risk_scenario: str | None = None, source: str | None = None):
    with Session(engine) as session:
        statement = select(Rule)
        if severity:
            statement = statement.where(Rule.severity == severity)
        if risk_scenario:
            statement = statement.where(Rule.risk_scenario == risk_scenario)
        if source:
            statement = statement.join(RuleDeployment, RuleDeployment.rule_id == Rule.rule_id).where(RuleDeployment.source == source).distinct()
        statement = statement.order_by(Rule.rule_id)

        rules = session.exec(statement).all()

        if mitre_tactic:
            rules = [r for r in rules if mitre_tactic in r.mitre_tactics]

        return rules

def get_rule_with_deployments(rule_id: str):
    with Session(engine) as session:
        rule = session.exec(select(Rule).where(Rule.rule_id == rule_id)).first()
        if not rule:
            return None

        deployments = session.exec(select(RuleDeployment).where(RuleDeployment.rule_id == rule_id)).all()
        return rule, deployments

def create_rule(rule: dict):
    with Session(engine) as session:
        existing = session.exec(select(Rule).where(Rule.rule_id == rule["rule_id"])).first()
        if existing:
            raise ValueError(f"rule {rule['rule_id']} already exists")

        new_rule = Rule(
            rule_id=rule["rule_id"],
            title=rule["title"],
            logsource=rule["logsource"],
            selections=rule["selections"],
            condition=rule["condition"],
            severity=rule["severity"],
            enabled=rule.get("enabled", True),
            mitre_tactics=rule.get("mitre_tactics", []),
            risk_scenario=rule.get("risk_scenario"),
        )
        session.add(new_rule)
        session.commit()
        session.refresh(new_rule)
        return new_rule

RULE_LOGIC_FIELDS = ("logsource", "selections", "condition")

def update_rule(rule_id: str, changes: dict):
    with Session(engine) as session:
        rule = session.exec(select(Rule).where(Rule.rule_id == rule_id)).first()
        if not rule:
            raise ValueError(f"rule {rule_id} not found")

        for field, value in changes.items():
            setattr(rule, field, value)

        if any(field in changes for field in RULE_LOGIC_FIELDS):
            rule.version += 1

        session.add(rule)
        session.commit()
        session.refresh(rule)
        return rule

def toggle_rule_deployment(rule_id: str, deployment_id: int, enabled: bool):
    with Session(engine) as session:
        deployment = session.get(RuleDeployment, deployment_id)
        if not deployment or deployment.rule_id != rule_id:
            raise ValueError(f"deployment {deployment_id} not found for rule {rule_id}")

        deployment.enabled = enabled
        session.add(deployment)
        session.commit()
        session.refresh(deployment)
        return deployment

VALID_INCIDENT_STATUSES = {"open", "investigating", "resolved"}

def list_incidents(status: str | None = None, severity: str | None = None):
    with Session(engine) as session:
        statement = select(Incident).order_by(Incident.last_seen.desc())
        if status:
            statement = statement.where(Incident.status == status)
        incidents = session.exec(statement).all()

        if severity:
            filtered = []
            for incident in incidents:
                findings = session.exec(
                    select(Finding).join(IncidentFinding, IncidentFinding.finding_id == Finding.id).where(IncidentFinding.incident_id == incident.id)
                ).all()
                if any(f.severity == severity for f in findings):
                    filtered.append(incident)
            incidents = filtered

        return incidents

SEVERITY_RANKS = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# an incident is as severe as its worst linked finding
def incident_severities(incident_ids: list) -> dict:
    if not incident_ids:
        return {}
    with Session(engine) as session:
        rows = session.exec(
            select(IncidentFinding.incident_id, Finding.severity)
            .join(Finding, Finding.id == IncidentFinding.finding_id)
            .where(IncidentFinding.incident_id.in_(incident_ids))
        ).all()
    worst = {}
    for incident_id, severity in rows:
        if SEVERITY_RANKS.get(severity, -1) > SEVERITY_RANKS.get(worst.get(incident_id), -1):
            worst[incident_id] = severity
    return worst

def get_incident_detail(incident_id: int):
    with Session(engine) as session:
        incident = session.get(Incident, incident_id)
        findings = session.exec(
            select(Finding)
            .join(IncidentFinding, IncidentFinding.finding_id == Finding.id)
            .where(IncidentFinding.incident_id == incident_id)
            .order_by(Finding.occurred_at)
        ).all()
        return {"incident": incident, "findings": findings}

def update_incident_status(incident_id: int, status: str):
    if status not in VALID_INCIDENT_STATUSES:
        raise ValueError(f"invalid incident status: {status}")

    with Session(engine) as session:
        incident = session.get(Incident, incident_id)
        if not incident:
            raise ValueError(f"incident {incident_id} not found")

        incident.status = status
        session.add(incident)
        session.commit()
        session.refresh(incident)
        return incident

def update_incident_assignee(incident_id: int, user_id: int | None):
    with Session(engine) as session:
        incident = session.get(Incident, incident_id)
        if not incident:
            raise ValueError(f"incident {incident_id} not found")

        if user_id is not None and not session.get(User, user_id):
            raise ValueError(f"user {user_id} not found")

        incident.assigned_user_id = user_id
        session.add(incident)
        session.commit()
        session.refresh(incident)
        return incident

def list_unlinked_findings():
    with Session(engine) as session:
        linked_ids = select(IncidentFinding.finding_id)
        statement = select(Finding).where(Finding.id.not_in(linked_ids)).order_by(Finding.occurred_at.desc())
        return session.exec(statement).all()

FINDING_STATUSES = ("open", "acknowledged", "resolved", "false_positive")
TRIAGE_STATUSES = ("open", "acknowledged")

def _finding_out(finding, rule_title: str | None, incident_id: int | None = None, username: str | None = None) -> dict:
    return {**finding.model_dump(), "rule_title": rule_title, "incident_id": incident_id, "username": username}

# a finding can sit in more than one incident; the detail view links the earliest
def _findings_select():
    incident_id = select(func.min(IncidentFinding.incident_id)).where(IncidentFinding.finding_id == Finding.id).scalar_subquery()
    return (
        select(Finding, Rule.title, incident_id, Identity.username)
        .join(Rule, Rule.rule_id == Finding.rule_id, isouter=True)
        .join(Identity, Identity.id == Finding.identity_id, isouter=True)
    )

def list_findings(statuses: list[str] | None, unlinked: bool, limit: int, offset: int):
    with Session(engine) as session:
        statement = _findings_select()
        if statuses:
            statement = statement.where(Finding.status.in_(statuses))
        if unlinked:
            statement = statement.where(Finding.id.not_in(select(IncidentFinding.finding_id)))
        statement = statement.order_by(Finding.occurred_at.desc(), Finding.id.desc()).offset(offset).limit(limit)
        return [_finding_out(*row) for row in session.exec(statement).all()]

def count_findings_to_triage():
    with Session(engine) as session:
        return session.exec(select(func.count()).select_from(Finding).where(Finding.status.in_(TRIAGE_STATUSES))).one()

def update_finding(finding_id: int, actor_id: int | None, status: str | None = None, assigned_user_id: int | None = None, reassign: bool = False):
    if status is not None and status not in FINDING_STATUSES:
        raise ValueError("invalid finding status")
    with Session(engine) as session:
        finding = session.get(Finding, finding_id)
        if not finding:
            raise ValueError("finding not found")
        if reassign and assigned_user_id is not None and not session.get(User, assigned_user_id):
            raise ValueError("assigned user not found")

        audit = []
        if status is not None and status != finding.status:
            audit.append(("finding.status_changed", {"from": finding.status, "to": status}))
            finding.status = status
        if reassign and assigned_user_id != finding.assigned_user_id:
            audit.append(("finding.reassigned", {"from": finding.assigned_user_id, "to": assigned_user_id}))
            finding.assigned_user_id = assigned_user_id
        finding.updated_at = datetime.now(timezone.utc)
        session.add(finding)
        for action, details in audit:
            session.add(AuditLog(actor_id=actor_id, action=action, resource_type="finding", resource_id=finding_id, details=details))
        session.commit()
        return _finding_out(*session.exec(_findings_select().where(Finding.id == finding_id)).one())

# closing an incident closes what's still in triage under it; a false positive keeps its verdict
def resolve_incident_findings(incident_id: int, actor_id: int | None):
    with Session(engine) as session:
        findings = session.exec(
            select(Finding).join(IncidentFinding, IncidentFinding.finding_id == Finding.id)
            .where(IncidentFinding.incident_id == incident_id, Finding.status.in_(TRIAGE_STATUSES))
        ).all()
        for finding in findings:
            session.add(AuditLog(actor_id=actor_id, action="finding.status_changed", resource_type="finding", resource_id=finding.id,
                                 details={"from": finding.status, "to": "resolved", "via_incident": incident_id}))
            finding.status = "resolved"
            finding.updated_at = datetime.now(timezone.utc)
            session.add(finding)
        session.commit()

def get_normalized_event_detail(event_id: int):
    with Session(engine) as session:
        event = session.get(NormalizedEvent, event_id)
        if not event:
            return None
        raw = session.get(SecurityEvent, event.raw_event_id)
        finding_id = next((f.id for f in session.exec(select(Finding)).all() if event.id in f.evidence_event_ids), None)
        return {
            "id": event.id,
            "source": event.source,
            "category": event.category,
            "action": event.action,
            "outcome": event.outcome,
            "identity_id": event.identity_id,
            "device_id": event.device_id,
            "hostname": event.hostname,
            "src_ip": event.src_ip,
            "dst_ip": event.dst_ip,
            "severity": "high" if finding_id else (event.severity or "low"),
            "finding_id": finding_id,
            "event_time": event.event_time,
            "attributes": event.attributes,
            "raw": {"source": raw.source, "event_type": raw.event_type, "payload": raw.payload},
        }

# everything filters and pages in SQL: a live SOC holds a week of events, far too many to load and slice
def list_normalized_events(severity: str | None = None, outcome: str | None = None, identity_id: int | None = None, source: str | None = None, q: str | None = None, ids: list[int] | None = None, limit: int = 50, offset: int = 0):
    with Session(engine) as session:
        # an event a finding cites counts as high, whatever its own severity
        linked = select(Finding.id).where(Finding.evidence_event_ids.op("@>")(func.jsonb_build_array(NormalizedEvent.id))).exists()

        statement = select(NormalizedEvent)
        if ids is not None:
            statement = statement.where(NormalizedEvent.id.in_(ids))
        if outcome:
            statement = statement.where(NormalizedEvent.outcome == outcome)
        if identity_id is not None:
            statement = statement.where(NormalizedEvent.identity_id == identity_id)
        if source:
            stored_source = "meraki" if source == "meraki_syslog" else source
            statement = statement.where(NormalizedEvent.source == stored_source)
            if stored_source == "meraki":
                is_syslog = SecurityEvent.event_type.in_(SYSLOG_EVENT_TYPES)
                statement = statement.join(SecurityEvent, SecurityEvent.id == NormalizedEvent.raw_event_id).where(is_syslog if source == "meraki_syslog" else ~is_syslog)
        if q:
            usernames = select(Identity.id).where(Identity.username == q)
            statement = statement.where((NormalizedEvent.hostname == q) | NormalizedEvent.identity_id.in_(usernames))
        if severity == "high":
            statement = statement.where(linked | (NormalizedEvent.severity == "high"))
        elif severity:
            statement = statement.where(~linked, func.coalesce(NormalizedEvent.severity, "low") == severity)
        statement = statement.order_by(NormalizedEvent.event_time.desc(), NormalizedEvent.id.desc())
        if ids is None:
            statement = statement.offset(offset).limit(limit)
        events = session.exec(statement).all()

        finding_id_by_event_id = {}
        if events:
            rows = session.exec(text(
                "SELECT f.id, elem::int FROM findings f CROSS JOIN LATERAL jsonb_array_elements_text(f.evidence_event_ids) elem "
                "WHERE elem::int = ANY(:ids) ORDER BY f.id"
            ).bindparams(ids=[e.id for e in events])).all()
            for finding_id, event_id in rows:
                finding_id_by_event_id.setdefault(event_id, finding_id)

        results = []
        for event in events:
            finding_id = finding_id_by_event_id.get(event.id)
            effective_severity = "high" if finding_id else (event.severity or "low")
            results.append({
                "id": event.id,
                "source": event.source,
                "category": event.category,
                "action": event.action,
                "outcome": event.outcome,
                "identity_id": event.identity_id,
                "device_id": event.device_id,
                "hostname": event.hostname,
                "src_ip": event.src_ip,
                "dst_ip": event.dst_ip,
                "severity": effective_severity,
                "finding_id": finding_id,
                "event_time": event.event_time,
            })
        return results

# findings, incidents and audit rows are kept forever; a finding whose evidence was pruned still reads fine
def prune_old_events(retention_days: int, now) -> int:
    cutoff = now - timedelta(days=retention_days)
    # one statement, no ids round-tripped: a days-long backlog would blow postgres's 65535 bind-parameter cap.
    # TIP matches still point at their raw event, so those security_events stay
    with Session(engine) as session:
        deleted = session.exec(text(
            "WITH gone AS (DELETE FROM normalized_events WHERE event_time < :cutoff RETURNING raw_event_id), "
            "raw AS (DELETE FROM security_events s USING gone WHERE s.id = gone.raw_event_id "
            "AND NOT EXISTS (SELECT 1 FROM matches m WHERE m.event_id = s.id) RETURNING s.id) "
            "SELECT count(*) FROM gone"
        ).bindparams(cutoff=cutoff)).one()[0]
        session.commit()
        return deleted

def list_distinct_mitre_tactics():
    with Session(engine) as session:
        rules = session.exec(select(Rule)).all()
        tactics = {tactic for rule in rules for tactic in rule.mitre_tactics}
        return sorted(tactics)

def list_distinct_risk_scenarios():
    with Session(engine) as session:
        rules = session.exec(select(Rule)).all()
        scenarios = {rule.risk_scenario for rule in rules if rule.risk_scenario}
        return sorted(scenarios)

def list_enabled_rules():
    with Session(engine) as session:
        statement = select(Rule).where(Rule.enabled == True)
        return session.exec(statement).all()

def _attribute_text(value):
    return value if isinstance(value, str) else json.dumps(value)

# attributes is JSONB so ->> gives text; compare against the value's JSON text form, else ints (LogonType etc) hit "text = integer"
def _selection_filter(field: str, expected):
    is_attribute = not hasattr(NormalizedEvent, field)
    column = NormalizedEvent.attributes[field].astext if is_attribute else getattr(NormalizedEvent, field)
    if isinstance(expected, dict):
        # mirrors rule_engine._matches_text: every operator given must hold
        text = func.lower(column)
        clauses = []
        if "contains" in expected:
            clauses.append(text.contains(expected["contains"].lower(), autoescape=True))
        if "startswith" in expected:
            clauses.append(text.startswith(expected["startswith"].lower(), autoescape=True))
        if "contains_any" in expected:
            clauses.append(or_(*[text.contains(part.lower(), autoescape=True) for part in expected["contains_any"]]))
        clauses += [text.contains(part.lower(), autoescape=True) for part in expected.get("contains_all", [])]
        return and_(*clauses)
    if isinstance(expected, list):
        return column.in_([_attribute_text(v) for v in expected] if is_attribute else expected)
    return column == (_attribute_text(expected) if is_attribute else expected)

def get_normalized_events_matching(selection: dict, group_by: str, group_value, window_start, window_end, category: str | None = None):
    with Session(engine) as session:
        statement = select(NormalizedEvent).where(
            getattr(NormalizedEvent, group_by) == group_value,
            NormalizedEvent.event_time >= window_start,
            NormalizedEvent.event_time <= window_end,
        )
        if category is not None:
            statement = statement.where(NormalizedEvent.category == category)
        for field, expected in selection.items():
            statement = statement.where(_selection_filter(field, expected))

        return session.exec(statement).all()

def get_correlated_event(selection: dict, correlation_field: str, correlation_value: str, before_time):
    with Session(engine) as session:
        statement = select(NormalizedEvent).where(
            NormalizedEvent.attributes[correlation_field].astext == _attribute_text(correlation_value),
            NormalizedEvent.event_time < before_time,
        )
        for field, expected in selection.items():
            statement = statement.where(_selection_filter(field, expected))
        statement = statement.order_by(NormalizedEvent.event_time.desc())

        return session.exec(statement).first()

def get_recent_finding(after_rule_id: str, group_by: str, group_value, window_start, window_end):
    with Session(engine) as session:
        statement = (
            select(Finding)
            .where(
                Finding.rule_id == after_rule_id,
                getattr(Finding, group_by) == group_value,
                Finding.occurred_at >= window_start,
                Finding.occurred_at <= window_end,
            )
            .order_by(Finding.occurred_at.desc())
        )
        return session.exec(statement).first()

def finding_cites_event(rule_id: str, event_id: int) -> bool:
    with Session(engine) as session:
        statement = select(Finding.id).where(Finding.rule_id == rule_id, Finding.evidence_event_ids.op("@>")(func.jsonb_build_array(event_id)))
        return session.exec(statement).first() is not None

def insert_finding(rule_id: str, rule_version: int, severity: str, evidence_event_ids: list, explanation: str, occurred_at, identity_id: int | None = None, device_id: int | None = None, src_ip: str | None = None, hostname: str | None = None):
    with Session(engine) as session:
        finding = Finding(
            rule_id=rule_id,
            rule_version=rule_version,
            severity=severity,
            identity_id=identity_id,
            device_id=device_id,
            src_ip=src_ip,
            hostname=hostname,
            evidence_event_ids=evidence_event_ids,
            explanation=explanation,
            occurred_at=occurred_at,
        )
        session.add(finding)
        session.commit()
        session.refresh(finding)
        return finding

def create_or_update_incident(prior_finding_id: int, new_finding_id: int, title: str, occurred_at):
    with Session(engine) as session:
        existing_link = session.exec(select(IncidentFinding).where(IncidentFinding.finding_id == prior_finding_id)).first()

        if existing_link:
            incident = session.get(Incident, existing_link.incident_id)
            incident.last_seen = occurred_at
            session.add(incident)
            session.commit()
            session.refresh(incident)
        else:
            incident = Incident(title=title, first_seen=occurred_at, last_seen=occurred_at)
            session.add(incident)
            session.commit()
            session.refresh(incident)
            session.add(IncidentFinding(incident_id=incident.id, finding_id=prior_finding_id))
            session.commit()

        session.add(IncidentFinding(incident_id=incident.id, finding_id=new_finding_id))
        session.commit()
        session.refresh(incident)
        return incident