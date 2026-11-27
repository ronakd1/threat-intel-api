from datetime import datetime, timezone
from database import get_or_create_source, upsert_indicator, insert_observation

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
