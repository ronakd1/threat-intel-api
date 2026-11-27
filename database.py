from sqlmodel import create_engine
from models import User, Source, Indicator, Observation
from sqlmodel import Session, select
from config import DATABASE_URL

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