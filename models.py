from sqlmodel import SQLModel, Field, UniqueConstraint
from sqlalchemy import Column
from sqlalchemy.dialects.postgresql import JSONB
from datetime import datetime, timezone

class User(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    username: str
    email: str
    hashed_password: str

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

