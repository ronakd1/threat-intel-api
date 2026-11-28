from datetime import datetime, timezone
from database import get_or_create_source, upsert_indicator, insert_observation, get_or_create_relationship, get_relationships_for_indicator

def test_get_or_create_relationship_creates_when_missing(clean_db):
    now = datetime.now(timezone.utc)
    source = get_or_create_source("urlhaus")
    url_indicator = upsert_indicator("url", "http://example.test/payload", now)
    host_indicator = upsert_indicator("ipv4", "192.88.99.1", now)
    observation = insert_observation(url_indicator.id, source.id, fingerprint="fp-1", verdict="malicious", confidence=1.0)

    relationship = get_or_create_relationship(url_indicator.id, host_indicator.id, "hosted_on", observation.id)

    assert relationship.id is not None
    assert relationship.from_indicator_id == url_indicator.id
    assert relationship.to_indicator_id == host_indicator.id
    assert relationship.relation_type == "hosted_on"

def test_get_or_create_relationship_is_idempotent(clean_db):
    now = datetime.now(timezone.utc)
    source = get_or_create_source("urlhaus")
    url_indicator = upsert_indicator("url", "http://example.test/payload", now)
    host_indicator = upsert_indicator("ipv4", "192.88.99.1", now)
    observation = insert_observation(url_indicator.id, source.id, fingerprint="fp-1", verdict="malicious", confidence=1.0)

    first = get_or_create_relationship(url_indicator.id, host_indicator.id, "hosted_on", observation.id)
    second = get_or_create_relationship(url_indicator.id, host_indicator.id, "hosted_on", observation.id)

    assert second.id == first.id

def test_get_relationships_for_indicator_finds_outgoing_edge(clean_db):
    now = datetime.now(timezone.utc)
    source = get_or_create_source("urlhaus")
    url_indicator = upsert_indicator("url", "http://example.test/payload", now)
    host_indicator = upsert_indicator("ipv4", "192.88.99.1", now)
    observation = insert_observation(url_indicator.id, source.id, fingerprint="fp-1", verdict="malicious", confidence=1.0)
    get_or_create_relationship(url_indicator.id, host_indicator.id, "hosted_on", observation.id)

    results = get_relationships_for_indicator(url_indicator.id)

    assert len(results) == 1
    direction, relationship, related_indicator = results[0]
    assert direction == "outgoing"
    assert related_indicator.id == host_indicator.id

def test_get_relationships_for_indicator_finds_incoming_edge(clean_db):
    now = datetime.now(timezone.utc)
    source = get_or_create_source("urlhaus")
    url_indicator = upsert_indicator("url", "http://example.test/payload", now)
    host_indicator = upsert_indicator("ipv4", "192.88.99.1", now)
    observation = insert_observation(url_indicator.id, source.id, fingerprint="fp-1", verdict="malicious", confidence=1.0)
    get_or_create_relationship(url_indicator.id, host_indicator.id, "hosted_on", observation.id)

    results = get_relationships_for_indicator(host_indicator.id)

    assert len(results) == 1
    direction, relationship, related_indicator = results[0]
    assert direction == "incoming"
    assert related_indicator.id == url_indicator.id
