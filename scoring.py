HALF_LIFE_DAYS = 30
VERDICT_WEIGHTS = {"malicious": 1.0, "suspicious": 0.5}

def score_observations(observations: list[dict]):
    best_strength_by_source = {}

    for observation in observations:
        verdict_weight = VERDICT_WEIGHTS.get(observation["verdict"])
        if verdict_weight is None:
            continue

        freshness = 2 ** (-observation["age_days"] / HALF_LIFE_DAYS)
        strength = observation["reliability_weight"] * observation["confidence"] * verdict_weight * freshness

        source_id = observation["source_id"]
        if strength > best_strength_by_source.get(source_id, 0):
            best_strength_by_source[source_id] = strength

    if not best_strength_by_source:
        return None

    product_of_complements = 1.0
    for strength in best_strength_by_source.values():
        product_of_complements *= (1 - strength)

    return round(100 * (1 - product_of_complements))
