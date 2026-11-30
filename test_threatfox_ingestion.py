from main import ingest_threatfox_iocs
from database import get_or_create_source

def test_ingest_skips_a_malformed_ioc_without_aborting_the_batch(clean_db):
    good_ioc = {
        "id": "1", "ioc": "good-domain.test", "ioc_type": "domain",
        "confidence_level": 80, "first_seen": "2026-01-01 10:00:00 UTC", "last_seen": None,
    }
    bad_ioc = {
        "id": "2", "ioc": "10.0.0.1:4444", "ioc_type": "ip:port",
        "confidence_level": 80, "first_seen": "2026-01-01 10:00:00 UTC", "last_seen": None,
    }

    result = ingest_threatfox_iocs([good_ioc, bad_ioc])

    assert result == {"fetched": 2, "persisted": 1, "skipped": 1}

def test_ingest_updates_source_last_success(clean_db):
    good_ioc = {"id": "1", "ioc": "good-domain.test", "ioc_type": "domain",
                "confidence_level": 80, "first_seen": "2026-01-01 10:00:00 UTC", "last_seen": None}
    ingest_threatfox_iocs([good_ioc])
    source = get_or_create_source("threatfox")
    assert source.last_success_at is not None
