from datetime import datetime, timedelta, timezone
from database import get_or_create_source, upsert_indicator, insert_observation, list_indicators, get_indicator_by_id, get_observations_for_indicator, get_observations_with_source_reliability, update_indicator_risk_score, list_sources, update_source_last_success, insert_security_event, insert_match, get_match_by_id, list_users, list_indicator_findings, count_indicators, count_open_alerts, create_alert

def test_get_or_create_source_creates_when_missing(clean_db):
    source = get_or_create_source("abuseipdb")
    assert source.name == "abuseipdb"
    assert source.id is not None

def test_get_or_create_source_returns_existing_on_repeat_call(clean_db):
    first = get_or_create_source("abuseipdb")
    second = get_or_create_source("abuseipdb")
    assert second.id == first.id

def test_upsert_indicator_creates_when_missing(clean_db):
    now = datetime.now(timezone.utc)
    indicator = upsert_indicator("ipv4", "8.8.8.8", now)
    assert indicator.type == "ipv4"
    assert indicator.canonical_value == "8.8.8.8"
    assert indicator.first_seen == now
    assert indicator.last_seen == now

def test_upsert_indicator_updates_last_seen_on_repeat(clean_db):
    first_seen = datetime.now(timezone.utc)
    first = upsert_indicator("ipv4", "8.8.8.8", first_seen)

    last_seen = datetime.now(timezone.utc)
    second = upsert_indicator("ipv4", "8.8.8.8", last_seen)

    assert second.id == first.id
    assert second.first_seen == first_seen
    assert second.last_seen == last_seen

def test_insert_observation_creates_when_missing(clean_db):
    source = get_or_create_source("abuseipdb")
    indicator = upsert_indicator("ipv4", "8.8.8.8", datetime.now(timezone.utc))

    observation = insert_observation(indicator.id, source.id, fingerprint="fp-1", verdict="benign")

    assert observation.id is not None
    assert observation.indicator_id == indicator.id
    assert observation.source_id == source.id
    assert observation.verdict == "benign"

def test_insert_observation_is_idempotent_on_source_and_fingerprint(clean_db):
    source = get_or_create_source("abuseipdb")
    indicator = upsert_indicator("ipv4", "8.8.8.8", datetime.now(timezone.utc))

    first = insert_observation(indicator.id, source.id, fingerprint="fp-1", verdict="benign")
    second = insert_observation(indicator.id, source.id, fingerprint="fp-1", verdict="benign")

    assert second.id == first.id

def test_list_indicators_filters_by_type(clean_db):
    now = datetime.now(timezone.utc)
    upsert_indicator("ipv4", "8.8.8.8", now)
    upsert_indicator("domain", "example.test", now)

    results = list_indicators(type="domain")

    assert len(results) == 1
    assert results[0].canonical_value == "example.test"

def test_list_indicators_filters_by_substring(clean_db):
    now = datetime.now(timezone.utc)
    upsert_indicator("domain", "malicious-payload-host.test", now)
    upsert_indicator("domain", "benign.test", now)

    results = list_indicators(q="malicious-PAYLOAD")

    assert len(results) == 1
    assert results[0].canonical_value == "malicious-payload-host.test"

def test_list_indicators_respects_limit(clean_db):
    now = datetime.now(timezone.utc)
    upsert_indicator("ipv4", "1.1.1.1", now)
    upsert_indicator("ipv4", "2.2.2.2", now)
    upsert_indicator("ipv4", "3.3.3.3", now)

    results = list_indicators(limit=2)

    assert len(results) == 2

def test_list_indicator_findings_sort_risk_excludes_stale_indicators(clean_db):
    now = datetime.now(timezone.utc)
    recent = upsert_indicator("ipv4", "1.1.1.1", now)
    update_indicator_risk_score(recent.id, risk_score=50, score_version=1)

    stale = upsert_indicator("ipv4", "2.2.2.2", now - timedelta(days=30))
    update_indicator_risk_score(stale.id, risk_score=90, score_version=1)

    results = list_indicator_findings(sort="risk", since_hours=168)

    assert len(results) == 1
    assert results[0].canonical_value == "1.1.1.1"

def test_list_indicator_findings_sort_risk_puts_unscored_indicators_last(clean_db):
    now = datetime.now(timezone.utc)
    unscored = upsert_indicator("ipv4", "3.3.3.3", now)

    scored = upsert_indicator("ipv4", "4.4.4.4", now)
    update_indicator_risk_score(scored.id, risk_score=50, score_version=1)

    results = list_indicator_findings(sort="risk", since_hours=168)

    assert [r.canonical_value for r in results] == ["4.4.4.4", "3.3.3.3"]

def test_list_indicator_findings_sort_new_orders_by_first_seen_with_latest_source(clean_db):
    now = datetime.now(timezone.utc)
    source_a = get_or_create_source("source-a")
    source_b = get_or_create_source("source-b")

    older = upsert_indicator("domain", "older.test", now - timedelta(days=2))
    insert_observation(older.id, source_a.id, fingerprint="fp-a", verdict="malicious", confidence=0.5, observed_at=now - timedelta(days=2))

    newer = upsert_indicator("domain", "newer.test", now - timedelta(hours=1))
    insert_observation(newer.id, source_b.id, fingerprint="fp-b", verdict="malicious", confidence=0.9, observed_at=now - timedelta(hours=1))

    results = list_indicator_findings(sort="new", since_hours=24)

    assert len(results) == 1
    assert results[0].canonical_value == "newer.test"
    assert results[0].latest_source == "source-b"

def test_count_indicators_and_open_alerts(clean_db):
    now = datetime.now(timezone.utc)
    indicator_a = upsert_indicator("ipv4", "1.1.1.1", now)
    upsert_indicator("ipv4", "2.2.2.2", now)

    event = insert_security_event("test", "evt-1", now, "network_connection", "host-1", {})
    match = insert_match(event.id, indicator_a.id, "destination_ip", risk_snapshot=50)
    create_alert(match.id, severity="Critical")

    assert count_indicators() == 2
    assert count_open_alerts() == 1

def test_get_indicator_by_id_returns_none_when_missing(clean_db):
    assert get_indicator_by_id(999) is None

def test_get_indicator_by_id_returns_the_indicator(clean_db):
    created = upsert_indicator("ipv4", "8.8.8.8", datetime.now(timezone.utc))

    found = get_indicator_by_id(created.id)

    assert found.id == created.id
    assert found.canonical_value == "8.8.8.8"

def test_get_observations_for_indicator_includes_source_name(clean_db):
    source = get_or_create_source("abuseipdb")
    indicator = upsert_indicator("ipv4", "8.8.8.8", datetime.now(timezone.utc))
    insert_observation(indicator.id, source.id, fingerprint="fp-1", verdict="benign")

    rows = get_observations_for_indicator(indicator.id)

    assert len(rows) == 1
    observation, source_name = rows[0]
    assert source_name == "abuseipdb"
    assert observation.verdict == "benign"

def test_get_observations_with_source_reliability_includes_weight(clean_db):
    source = get_or_create_source("abuseipdb")
    indicator = upsert_indicator("ipv4", "8.8.8.8", datetime.now(timezone.utc))
    insert_observation(indicator.id, source.id, fingerprint="fp-1", verdict="benign")

    rows = get_observations_with_source_reliability(indicator.id)

    assert len(rows) == 1
    observation, reliability_weight = rows[0]
    assert reliability_weight == 1.0
    assert observation.verdict == "benign"

def test_update_indicator_risk_score_writes_score(clean_db):
    indicator = upsert_indicator("ipv4", "8.8.8.8", datetime.now(timezone.utc))

    updated = update_indicator_risk_score(indicator.id, risk_score=75, score_version=1)

    assert updated.risk_score == 75
    assert updated.score_version == 1

def test_list_sources_returns_all_sources(clean_db):
    get_or_create_source("abuseipdb")
    get_or_create_source("threatfox")
    results = list_sources()
    assert len(results) == 2
    assert {s.name for s in results} == {"abuseipdb", "threatfox"}

def test_update_source_last_success_sets_timestamp(clean_db):
    source = get_or_create_source("threatfox")
    assert source.last_success_at is None
    updated = update_source_last_success(source.id)
    assert updated.last_success_at is not None

def test_get_match_by_id_returns_the_match(clean_db):
    now = datetime.now(timezone.utc)
    event = insert_security_event("synthetic", "evt-1", now, "network_connection", "lab-vm-01", {"destination_ip": "1.2.3.4"})
    indicator = upsert_indicator("ipv4", "1.2.3.4", now)
    match = insert_match(event.id, indicator.id, "destination_ip", risk_snapshot=100)
    found = get_match_by_id(match.id)
    assert found.id == match.id
    assert found.event_id == event.id
    assert found.indicator_id == indicator.id

def test_list_users_returns_all_users(clean_db):
    from sqlmodel import Session
    from database import engine
    from models import User
    with Session(engine) as session:
        session.add(User(username="u1", email="u1@example.com", hashed_password="x"))
        session.add(User(username="u2", email="u2@example.com", hashed_password="x"))
        session.commit()
    results = list_users()
    assert {"u1", "u2"} <= {u.username for u in results}
