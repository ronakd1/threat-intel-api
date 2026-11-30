from sqlmodel import SQLModel, Field, UniqueConstraint
from sqlalchemy import Column
from sqlalchemy.dialects.postgresql import JSONB
from datetime import datetime, timezone

class User(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    username: str
    email: str
    hashed_password: str
    role: str = Field(default="analyst")

class Source(SQLModel, table=True):
    __tablename__ = "sources"

    id: int | None = Field(default=None, primary_key=True)
    name: str = Field(unique=True)
    enabled: bool = Field(default=True)
    reliability_weight: float = Field(default=1.0)
    last_success_at: datetime | None = Field(default=None)

class Indicator(SQLModel, table=True):
    __tablename__ = "indicators"
    __table_args__ = (UniqueConstraint("type", "canonical_value"),)

    id: int | None = Field(default=None, primary_key=True)
    type: str
    canonical_value: str
    first_seen: datetime
    last_seen: datetime
    risk_score: int | None = Field(default=None)
    score_version: int | None = Field(default=None)

class Observation(SQLModel, table=True):
    __tablename__ = "observations"
    __table_args__ = (UniqueConstraint("source_id", "fingerprint"),)

    id: int | None = Field(default=None, primary_key=True)
    indicator_id: int = Field(foreign_key="indicators.id")
    source_id: int = Field(foreign_key="sources.id")
    fingerprint: str
    verdict: str
    confidence: float | None = Field(default=None)
    observed_at: datetime | None = Field(default=None)
    ingested_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: datetime | None = Field(default=None)
    evidence_metadata: dict | None = Field(default=None, sa_column=Column("metadata", JSONB))

class SecurityEvent(SQLModel, table=True):
    __tablename__ = "security_events"
    __table_args__ = (UniqueConstraint("source", "external_event_id"),)

    id: int | None = Field(default=None, primary_key=True)
    source: str
    external_event_id: str
    occurred_at: datetime
    received_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    event_type: str
    hostname: str | None = Field(default=None)
    payload: dict = Field(sa_column=Column(JSONB, nullable=False))

class Match(SQLModel, table=True):
    __tablename__ = "matches"
    __table_args__ = (UniqueConstraint("event_id", "indicator_id", "matched_field"),)

    id: int | None = Field(default=None, primary_key=True)
    event_id: int = Field(foreign_key="security_events.id")
    indicator_id: int = Field(foreign_key="indicators.id")
    matched_field: str
    risk_snapshot: int | None = Field(default=None)

class Alert(SQLModel, table=True):
    __tablename__ = "alerts"

    id: int | None = Field(default=None, primary_key=True)
    match_id: int = Field(foreign_key="matches.id", unique=True)
    severity: str
    status: str = Field(default="open")
    assigned_user_id: int | None = Field(default=None, foreign_key="user.id")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class Relationship(SQLModel, table=True):
    __tablename__ = "relationships"
    __table_args__ = (UniqueConstraint("from_indicator_id", "to_indicator_id", "relation_type"),)

    id: int | None = Field(default=None, primary_key=True)
    from_indicator_id: int = Field(foreign_key="indicators.id")
    to_indicator_id: int = Field(foreign_key="indicators.id")
    relation_type: str
    evidence_observation_id: int = Field(foreign_key="observations.id")

class AuditLog(SQLModel, table=True):
    __tablename__ = "audit_logs"

    id: int | None = Field(default=None, primary_key=True)
    actor_id: int | None = Field(default=None, foreign_key="user.id")
    action: str
    resource_type: str
    resource_id: int
    occurred_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    details: dict | None = Field(default=None, sa_column=Column("metadata", JSONB))

