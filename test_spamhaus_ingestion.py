from main import ingest_spamhaus_entries
from database import get_or_create_source, find_indicator

def test_ingest_skips_a_malformed_line_without_aborting_the_batch(clean_db):
    result = ingest_spamhaus_entries(["1.10.16.0/20", "not-a-cidr"])

    assert result == {"fetched": 2, "persisted": 1, "skipped": 1}
    indicator = find_indicator("cidr", "1.10.16.0/20")
    assert indicator is not None

def test_ingest_updates_source_last_success(clean_db):
    ingest_spamhaus_entries(["2.26.75.0/24"])
    source = get_or_create_source("spamhaus")
    assert source.last_success_at is not None
