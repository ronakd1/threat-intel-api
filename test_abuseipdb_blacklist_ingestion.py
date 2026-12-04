from main import ingest_abuseipdb_blacklist
from database import get_or_create_source, get_observations_for_indicator, find_indicator

def test_ingest_persists_malicious_verdict_for_high_confidence_entry(clean_db):
    entry = {"ipAddress": "93.184.216.34", "abuseConfidenceScore": 90, "lastReportedAt": "2026-01-01T10:00:00+00:00"}

    result = ingest_abuseipdb_blacklist([entry])

    assert result == {"fetched": 1, "persisted": 1, "skipped": 0}
    indicator = find_indicator("ipv4", "93.184.216.34")
    rows = get_observations_for_indicator(indicator.id)
    assert rows[0][0].verdict == "malicious"

def test_ingest_persists_suspicious_verdict_for_mid_confidence_entry(clean_db):
    entry = {"ipAddress": "93.184.216.35", "abuseConfidenceScore": 40, "lastReportedAt": "2026-01-01T10:00:00+00:00"}

    result = ingest_abuseipdb_blacklist([entry])

    assert result == {"fetched": 1, "persisted": 1, "skipped": 0}
    indicator = find_indicator("ipv4", "93.184.216.35")
    rows = get_observations_for_indicator(indicator.id)
    assert rows[0][0].verdict == "suspicious"

def test_ingest_skips_a_malformed_entry_without_aborting_the_batch(clean_db):
    good_entry = {"ipAddress": "93.184.216.36", "abuseConfidenceScore": 80, "lastReportedAt": "2026-01-01T10:00:00+00:00"}
    bad_entry = {"ipAddress": "10.0.0.1", "abuseConfidenceScore": 80, "lastReportedAt": "2026-01-01T10:00:00+00:00"}

    result = ingest_abuseipdb_blacklist([good_entry, bad_entry])

    assert result == {"fetched": 2, "persisted": 1, "skipped": 1}

def test_ingest_updates_source_last_success(clean_db):
    entry = {"ipAddress": "93.184.216.37", "abuseConfidenceScore": 80, "lastReportedAt": "2026-01-01T10:00:00+00:00"}
    ingest_abuseipdb_blacklist([entry])
    source = get_or_create_source("abuseipdb")
    assert source.last_success_at is not None
