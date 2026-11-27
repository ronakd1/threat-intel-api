import json
from pathlib import Path
from datetime import datetime, timezone
from main import map_threatfox_observation, persist_threatfox_observation

FIXTURE = json.loads(Path("fixtures/threatfox_get_iocs.json").read_text())
DOMAIN_IOC = FIXTURE["data"][0]
IP_PORT_IOC = FIXTURE["data"][1]

def test_domain_ioc_maps_to_domain_type_and_value():
    type_, canonical_value, verdict, confidence, observed_at, fingerprint = map_threatfox_observation(DOMAIN_IOC)
    assert type_ == "domain"
    assert canonical_value == "example-malware-c2.test"

def test_ip_port_ioc_strips_port_and_maps_to_ipv4():
    type_, canonical_value, verdict, confidence, observed_at, fingerprint = map_threatfox_observation(IP_PORT_IOC)
    assert type_ == "ipv4"
    assert canonical_value == "192.88.99.1"

def test_verdict_is_always_malicious():
    type_, canonical_value, verdict, confidence, observed_at, fingerprint = map_threatfox_observation(DOMAIN_IOC)
    assert verdict == "malicious"

def test_confidence_is_confidence_level_scaled_to_0_1():
    type_, canonical_value, verdict, confidence, observed_at, fingerprint = map_threatfox_observation(DOMAIN_IOC)
    assert confidence == 0.8

def test_observed_at_comes_from_last_seen():
    type_, canonical_value, verdict, confidence, observed_at, fingerprint = map_threatfox_observation(DOMAIN_IOC)
    assert observed_at == datetime(2026, 1, 2, 12, 0, 0, tzinfo=timezone.utc)

def test_observed_at_falls_back_to_first_seen_when_last_seen_is_null():
    type_, canonical_value, verdict, confidence, observed_at, fingerprint = map_threatfox_observation(IP_PORT_IOC)
    assert observed_at == datetime(2026, 1, 3, 8, 0, 0, tzinfo=timezone.utc)

def test_fingerprint_is_the_threatfox_id():
    type_, canonical_value, verdict, confidence, observed_at, fingerprint = map_threatfox_observation(DOMAIN_IOC)
    assert fingerprint == "100001"

def test_persist_threatfox_observation_writes_indicator_and_observation(clean_db):
    observation = persist_threatfox_observation(DOMAIN_IOC)

    assert observation.id is not None
    assert observation.verdict == "malicious"
    assert observation.evidence_metadata == DOMAIN_IOC

def test_persist_threatfox_observation_is_idempotent_on_repeat_ingestion(clean_db):
    first = persist_threatfox_observation(DOMAIN_IOC)
    second = persist_threatfox_observation(DOMAIN_IOC)
    assert second.id == first.id
