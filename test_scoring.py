from scoring import score_observations, severity_for_score

def test_no_observations_means_no_score():
    assert score_observations([]) is None

def test_single_full_confidence_malicious_observation_saturates_to_100():
    observations = [
        {"source_id": 1, "verdict": "malicious", "confidence": 1.0, "reliability_weight": 1.0, "age_days": 0},
    ]
    assert score_observations(observations) == 100

def test_only_benign_observations_means_no_score():
    observations = [
        {"source_id": 1, "verdict": "benign", "confidence": 1.0, "reliability_weight": 1.0, "age_days": 0},
    ]
    assert score_observations(observations) is None

def test_only_unknown_observations_means_no_score():
    observations = [
        {"source_id": 1, "verdict": "unknown", "confidence": 1.0, "reliability_weight": 1.0, "age_days": 0},
    ]
    assert score_observations(observations) is None

def test_only_the_strongest_observation_per_source_counts():
    observations = [
        {"source_id": 1, "verdict": "malicious", "confidence": 0.2, "reliability_weight": 1.0, "age_days": 0},
        {"source_id": 1, "verdict": "malicious", "confidence": 0.6, "reliability_weight": 1.0, "age_days": 0},
    ]
    assert score_observations(observations) == 60

def test_two_independent_sources_compound():
    observations = [
        {"source_id": 1, "verdict": "malicious", "confidence": 0.5, "reliability_weight": 1.0, "age_days": 0},
        {"source_id": 2, "verdict": "malicious", "confidence": 0.5, "reliability_weight": 1.0, "age_days": 0},
    ]
    assert score_observations(observations) == 75

def test_older_evidence_scores_lower_via_freshness_decay():
    fresh = [{"source_id": 1, "verdict": "malicious", "confidence": 0.5, "reliability_weight": 1.0, "age_days": 0}]
    one_half_life_old = [{"source_id": 1, "verdict": "malicious", "confidence": 0.5, "reliability_weight": 1.0, "age_days": 30}]

    assert score_observations(fresh) == 50
    assert score_observations(one_half_life_old) == 25

def test_malicious_weighs_more_than_suspicious_at_equal_confidence():
    malicious = [{"source_id": 1, "verdict": "malicious", "confidence": 1.0, "reliability_weight": 1.0, "age_days": 0}]
    suspicious = [{"source_id": 1, "verdict": "suspicious", "confidence": 1.0, "reliability_weight": 1.0, "age_days": 0}]

    assert score_observations(malicious) == 100
    assert score_observations(suspicious) == 50

def test_lower_source_reliability_lowers_the_score():
    full_reliability = [{"source_id": 1, "verdict": "malicious", "confidence": 1.0, "reliability_weight": 1.0, "age_days": 0}]
    half_reliability = [{"source_id": 1, "verdict": "malicious", "confidence": 1.0, "reliability_weight": 0.5, "age_days": 0}]

    assert score_observations(full_reliability) == 100
    assert score_observations(half_reliability) == 50

def test_severity_for_score_null_is_unknown():
    assert severity_for_score(None) == "Unknown"

def test_severity_for_score_boundaries():
    assert severity_for_score(0) == "Low"
    assert severity_for_score(29) == "Low"
    assert severity_for_score(30) == "Medium"
    assert severity_for_score(59) == "Medium"
    assert severity_for_score(60) == "High"
    assert severity_for_score(79) == "High"
    assert severity_for_score(80) == "Critical"
    assert severity_for_score(100) == "Critical"
