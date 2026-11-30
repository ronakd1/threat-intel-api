from sqlmodel import create_engine
from models import User, Source, Indicator, Observation, SecurityEvent, Match, Alert, Relationship, AuditLog
from sqlmodel import Session, select
from config import DATABASE_URL
from datetime import datetime, timezone

engine = create_engine(DATABASE_URL)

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
            session.add(indicator)
            session.commit()
            session.refresh(indicator)
            return indicator

        indicator = Indicator(type=type, canonical_value=canonical_value, first_seen=now, last_seen=now)
        session.add(indicator)
        session.commit()
        session.refresh(indicator)
        return indicator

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

def list_indicators(type: str | None = None, limit: int = 50, offset: int = 0):
    with Session(engine) as session:
        statement = select(Indicator)
        if type:
            statement = statement.where(Indicator.type == type)
        statement = statement.offset(offset).limit(limit)
        return session.exec(statement).all()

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