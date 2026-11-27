from datetime import datetime, timezone
from main import map_abuseipdb_observation, persist_abuseipdb_observation

def test_zero_reports_means_unknown_verdict():
    data = {"abuseConfidenceScore": 0, "totalReports": 0, "isWhitelisted": False, "lastReportedAt": None}
    verdict, confidence, observed_at, fingerprint = map_abuseipdb_observation("8.8.8.8", data)
    assert verdict == "unknown"

def test_whitelisted_ip_is_benign_despite_high_score():
    data = {"abuseConfidenceScore": 90, "totalReports": 50, "isWhitelisted": True, "lastReportedAt": None}
    verdict, confidence, observed_at, fingerprint = map_abuseipdb_observation("8.8.8.8", data)
    assert verdict == "benign"

def test_high_score_means_malicious():
    data = {"abuseConfidenceScore": 75, "totalReports": 10, "isWhitelisted": False, "lastReportedAt": None}
    verdict, confidence, observed_at, fingerprint = map_abuseipdb_observation("1.2.3.4", data)
    assert verdict == "malicious"

def test_low_score_means_suspicious():
    data = {"abuseConfidenceScore": 20, "totalReports": 10, "isWhitelisted": False, "lastReportedAt": None}
    verdict, confidence, observed_at, fingerprint = map_abuseipdb_observation("1.2.3.4", data)
    assert verdict == "suspicious"

def test_zero_score_with_reports_means_benign():
    data = {"abuseConfidenceScore": 0, "totalReports": 235, "isWhitelisted": False, "lastReportedAt": None}
    verdict, confidence, observed_at, fingerprint = map_abuseipdb_observation("8.8.8.8", data)
    assert verdict == "benign"

def test_confidence_is_score_scaled_to_0_1():
    data = {"abuseConfidenceScore": 75, "totalReports": 10, "isWhitelisted": False, "lastReportedAt": None}
    verdict, confidence, observed_at, fingerprint = map_abuseipdb_observation("1.2.3.4", data)
    assert confidence == 0.75

def test_observed_at_comes_from_last_reported_at():
    data = {"abuseConfidenceScore": 50, "totalReports": 10, "isWhitelisted": False, "lastReportedAt": "2026-11-27T19:15:48+00:00"}
    verdict, confidence, observed_at, fingerprint = map_abuseipdb_observation("1.2.3.4", data)
    assert observed_at == datetime(2026, 11, 27, 19, 15, 48, tzinfo=timezone.utc)

def test_fingerprint_includes_ip_and_last_reported_at():
    data = {"abuseConfidenceScore": 50, "totalReports": 10, "isWhitelisted": False, "lastReportedAt": "2026-11-27T19:15:48+00:00"}
    verdict, confidence, observed_at, fingerprint = map_abuseipdb_observation("1.2.3.4", data)
    assert fingerprint == "1.2.3.4:2026-11-27T19:15:48+00:00"

def test_persist_abuseipdb_observation_writes_indicator_and_observation(clean_db):
    data = {"abuseConfidenceScore": 50, "totalReports": 10, "isWhitelisted": False, "lastReportedAt": "2026-11-27T19:15:48+00:00"}
    observation = persist_abuseipdb_observation("8.8.8.8", data)

    assert observation.id is not None
    assert observation.verdict == "malicious"
    assert observation.evidence_metadata == data

def test_persist_abuseipdb_observation_is_idempotent_on_repeat_lookup(clean_db):
    data = {"abuseConfidenceScore": 50, "totalReports": 10, "isWhitelisted": False, "lastReportedAt": "2026-11-27T19:15:48+00:00"}
    first = persist_abuseipdb_observation("8.8.8.8", data)
    second = persist_abuseipdb_observation("8.8.8.8", data)
    assert second.id == first.id
