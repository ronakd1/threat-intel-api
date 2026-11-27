from datetime import datetime, timezone
from database import get_or_create_source, upsert_indicator, insert_observation
from main import recompute_indicator_risk_score

def test_recompute_writes_a_positive_score_for_a_fresh_malicious_observation(clean_db):
    source = get_or_create_source("threatfox")
    indicator = upsert_indicator("ipv4", "8.8.8.8", datetime.now(timezone.utc))
    insert_observation(indicator.id, source.id, fingerprint="fp-1", verdict="malicious", confidence=1.0, observed_at=datetime.now(timezone.utc))

    updated = recompute_indicator_risk_score(indicator.id)

    assert updated.risk_score == 100

def test_recompute_leaves_score_null_when_no_observations_exist(clean_db):
    indicator = upsert_indicator("ipv4", "8.8.8.8", datetime.now(timezone.utc))

    updated = recompute_indicator_risk_score(indicator.id)

    assert updated.risk_score is None

def test_recompute_uses_ingested_at_when_observed_at_is_missing(clean_db):
    source = get_or_create_source("threatfox")
    indicator = upsert_indicator("ipv4", "8.8.8.8", datetime.now(timezone.utc))
    insert_observation(indicator.id, source.id, fingerprint="fp-1", verdict="malicious", confidence=0.5, observed_at=None)

    updated = recompute_indicator_risk_score(indicator.id)

    assert updated.risk_score == 50
