import os

SIMULATOR_SEED = int(os.getenv("SIMULATOR_SEED", "42"))
SIMULATOR_PORT = int(os.getenv("SIMULATOR_PORT", "8001"))
# live: endless now-stamped stream; replay: the fixed 2026 batches the e2e tests pin
SIMULATOR_MODE = os.getenv("SIMULATOR_MODE", "live")
SIMULATOR_TZ = os.getenv("SIMULATOR_TZ", "America/New_York")

_inject_scenario_at = os.getenv("SIMULATOR_INJECT_SCENARIO_AT")
SIMULATOR_INJECT_SCENARIO_AT = int(_inject_scenario_at) if _inject_scenario_at else None
