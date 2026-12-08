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
    country: str | None = Field(default=None, index=True)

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

class Identity(SQLModel, table=True):
    __tablename__ = "identities"

    id: int | None = Field(default=None, primary_key=True)
    external_id: str = Field(unique=True)
    username: str
    display_name: str

class Device(SQLModel, table=True):
    __tablename__ = "devices"

    id: int | None = Field(default=None, primary_key=True)
    external_id: str = Field(unique=True)
    hostname: str
    device_type: str
    mac_address: str | None = Field(default=None, unique=True, index=True)
    primary_identity_id: int | None = Field(default=None, foreign_key="identities.id")

class DHCPLease(SQLModel, table=True):
    __tablename__ = "dhcp_leases"

    id: int | None = Field(default=None, primary_key=True)
    mac: str
    ip: str = Field(index=True)
    leased_at: datetime
    expires_at: datetime

class NormalizedEvent(SQLModel, table=True):
    __tablename__ = "normalized_events"

    id: int | None = Field(default=None, primary_key=True)
    raw_event_id: int = Field(foreign_key="security_events.id", unique=True)
    source: str
    category: str
    action: str
    outcome: str
    identity_id: int | None = Field(default=None, foreign_key="identities.id")
    device_id: int | None = Field(default=None, foreign_key="devices.id")
    hostname: str | None = Field(default=None)
    src_ip: str | None = Field(default=None)
    dst_ip: str | None = Field(default=None)
    severity: str | None = Field(default=None)
    attributes: dict = Field(default_factory=dict, sa_column=Column(JSONB, nullable=False))
    event_time: datetime
    schema_version: int = Field(default=1)

class ConnectorState(SQLModel, table=True):
    __tablename__ = "connector_state"

    id: int | None = Field(default=None, primary_key=True)
    source: str = Field(unique=True)
    cursor: str | None = Field(default=None)
    last_polled_at: datetime | None = Field(default=None)
    last_success_at: datetime | None = Field(default=None)
    consecutive_failures: int = Field(default=0)
    enabled: bool = Field(default=True)

class Rule(SQLModel, table=True):
    __tablename__ = "rules"

    id: int | None = Field(default=None, primary_key=True)
    rule_id: str = Field(unique=True)
    version: int = Field(default=1)
    title: str
    logsource: dict = Field(sa_column=Column(JSONB, nullable=False))
    selections: dict = Field(sa_column=Column(JSONB, nullable=False))
    condition: dict = Field(sa_column=Column(JSONB, nullable=False))
    severity: str
    enabled: bool = Field(default=True)
    mitre_tactics: list = Field(default_factory=list, sa_column=Column(JSONB, nullable=False))
    risk_scenario: str | None = Field(default=None)

class Finding(SQLModel, table=True):
    __tablename__ = "findings"

    id: int | None = Field(default=None, primary_key=True)
    rule_id: str = Field(foreign_key="rules.rule_id")
    rule_version: int
    severity: str
    identity_id: int | None = Field(default=None, foreign_key="identities.id")
    device_id: int | None = Field(default=None, foreign_key="devices.id")
    src_ip: str | None = Field(default=None)
    hostname: str | None = Field(default=None)
    evidence_event_ids: list = Field(sa_column=Column(JSONB, nullable=False))
    explanation: str
    occurred_at: datetime
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    status: str = Field(default="open")
    assigned_user_id: int | None = Field(default=None, foreign_key="user.id")
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class Incident(SQLModel, table=True):
    __tablename__ = "incidents"

    id: int | None = Field(default=None, primary_key=True)
    status: str = Field(default="open")
    risk_score: int | None = Field(default=None)
    title: str
    first_seen: datetime
    last_seen: datetime
    assigned_user_id: int | None = Field(default=None, foreign_key="user.id")

class IncidentFinding(SQLModel, table=True):
    __tablename__ = "incident_findings"
    __table_args__ = (UniqueConstraint("incident_id", "finding_id"),)

    id: int | None = Field(default=None, primary_key=True)
    incident_id: int = Field(foreign_key="incidents.id")
    finding_id: int = Field(foreign_key="findings.id")

class RuleDeployment(SQLModel, table=True):
    __tablename__ = "rule_deployments"

    id: int | None = Field(default=None, primary_key=True)
    rule_id: str = Field(foreign_key="rules.rule_id")
    source: str
    technology: str
    enabled: bool = Field(default=True)
    deployed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class AuditLog(SQLModel, table=True):
    __tablename__ = "audit_logs"

    id: int | None = Field(default=None, primary_key=True)
    actor_id: int | None = Field(default=None, foreign_key="user.id")
    action: str
    resource_type: str
    resource_id: int
    occurred_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    details: dict | None = Field(default=None, sa_column=Column("metadata", JSONB))

