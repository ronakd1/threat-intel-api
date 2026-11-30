import json
from pathlib import Path
from datetime import datetime, timezone
from main import map_urlhaus_observation, persist_urlhaus_observation, ingest_urlhaus_urls
from database import get_relationships_for_indicator, get_or_create_source

FIXTURE = json.loads(Path("fixtures/urlhaus_recent.json").read_text())
DOMAIN_URL = FIXTURE["urls"][0]
IP_URL = FIXTURE["urls"][1]

def test_maps_to_url_type_and_normalized_value():
    type_, canonical_value, verdict, confidence, observed_at, fingerprint = map_urlhaus_observation(DOMAIN_URL)
    assert type_ == "url"
    assert canonical_value == "http://malicious-payload-host.test/drop/r4z0r.exe"

def test_verdict_is_always_malicious_and_confidence_is_1():
    type_, canonical_value, verdict, confidence, observed_at, fingerprint = map_urlhaus_observation(DOMAIN_URL)
    assert verdict == "malicious"
    assert confidence == 1.0

def test_observed_at_comes_from_date_added():
    type_, canonical_value, verdict, confidence, observed_at, fingerprint = map_urlhaus_observation(DOMAIN_URL)
    assert observed_at == datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc)

def test_fingerprint_is_the_urlhaus_id():
    type_, canonical_value, verdict, confidence, observed_at, fingerprint = map_urlhaus_observation(DOMAIN_URL)
    assert fingerprint == "200001"

def test_ip_hosted_url_also_maps_to_url_type_not_ipv4():
    type_, canonical_value, verdict, confidence, observed_at, fingerprint = map_urlhaus_observation(IP_URL)
    assert type_ == "url"
    assert canonical_value == "http://192.88.99.1:8080/payload"

def test_persist_urlhaus_observation_writes_indicator_and_observation(clean_db):
    observation = persist_urlhaus_observation(DOMAIN_URL)

    assert observation.id is not None
    assert observation.verdict == "malicious"
    assert observation.evidence_metadata == DOMAIN_URL

def test_persist_urlhaus_observation_is_idempotent_on_repeat_ingestion(clean_db):
    first = persist_urlhaus_observation(DOMAIN_URL)
    second = persist_urlhaus_observation(DOMAIN_URL)
    assert second.id == first.id

def test_ingest_urlhaus_urls_skips_malformed_entries_without_aborting_batch(clean_db):
    bad_entry = {**DOMAIN_URL, "id": "999", "url": "not-a-valid-url"}

    result = ingest_urlhaus_urls([DOMAIN_URL, IP_URL, bad_entry])

    assert result == {"fetched": 3, "persisted": 2, "skipped": 1}

def test_persist_urlhaus_observation_links_url_to_its_host(clean_db):
    observation = persist_urlhaus_observation(IP_URL)

    url_indicator_id = observation.indicator_id
    results = get_relationships_for_indicator(url_indicator_id)

    assert len(results) == 1
    direction, relationship, related_indicator = results[0]
    assert direction == "outgoing"
    assert relationship.relation_type == "hosted_on"
    assert related_indicator.type == "ipv4"
    assert related_indicator.canonical_value == "192.88.99.1"

def test_persist_urlhaus_observation_links_domain_hosted_url_to_domain_type(clean_db):
    observation = persist_urlhaus_observation(DOMAIN_URL)

    results = get_relationships_for_indicator(observation.indicator_id)

    assert len(results) == 1
    direction, relationship, related_indicator = results[0]
    assert related_indicator.type == "domain"
    assert related_indicator.canonical_value == "malicious-payload-host.test"

def test_ingest_urlhaus_urls_updates_source_last_success(clean_db):
    ingest_urlhaus_urls([DOMAIN_URL])
    source = get_or_create_source("urlhaus")
    assert source.last_success_at is not None
