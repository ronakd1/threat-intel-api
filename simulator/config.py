import os

SIMULATOR_SEED = int(os.getenv("SIMULATOR_SEED", "42"))
SIMULATOR_PORT = int(os.getenv("SIMULATOR_PORT", "8001"))

_inject_scenario_at = os.getenv("SIMULATOR_INJECT_SCENARIO_AT")
SIMULATOR_INJECT_SCENARIO_AT = int(_inject_scenario_at) if _inject_scenario_at else None
