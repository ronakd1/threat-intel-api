from datetime import datetime, timezone
from fastapi import FastAPI, Request, Response
from simulator.config import SIMULATOR_SEED, SIMULATOR_INJECT_SCENARIO_AT, SIMULATOR_MODE
from simulator.inventory import generate_inventory
from simulator.ad_events import generate_benign_ad_events, inject_failed_login_burst_scenario
from simulator.defender_events import generate_benign_defender_events, inject_lolbin_then_persistence_scenario
from simulator.meraki_events import generate_benign_meraki_events, inject_malicious_file_then_alert_scenario
from simulator.meraki_syslog import generate_benign_meraki_syslog, inject_lateral_scan_scenario, inject_beaconing_scenario, inject_known_bad_ip_scenario, load_known_bad_ip
from simulator import live

app = FastAPI()

# replay batches are cheap to build, so they exist in both modes; routes pick per request
IDENTITIES, DEVICES, LEASES = generate_inventory(SIMULATOR_SEED)
AD_EVENTS = generate_benign_ad_events(SIMULATOR_SEED, IDENTITIES, DEVICES, count=1000, start_time=datetime(2026, 1, 1, tzinfo=timezone.utc))
DEFENDER_EVENTS = generate_benign_defender_events(SIMULATOR_SEED, IDENTITIES, DEVICES, count=1000, start_time=datetime(2026, 1, 1, tzinfo=timezone.utc))
MERAKI_EVENTS = generate_benign_meraki_events(SIMULATOR_SEED, IDENTITIES, DEVICES, count=1000, start_time=datetime(2026, 1, 1, tzinfo=timezone.utc))
MERAKI_SYSLOG_LINES = generate_benign_meraki_syslog(SIMULATOR_SEED, IDENTITIES, DEVICES, count=2000, start_time=datetime(2026, 1, 1, tzinfo=timezone.utc))

if SIMULATOR_INJECT_SCENARIO_AT is not None:
    AD_EVENTS = inject_failed_login_burst_scenario(AD_EVENTS, SIMULATOR_SEED, IDENTITIES, DEVICES, SIMULATOR_INJECT_SCENARIO_AT)
    DEFENDER_EVENTS = inject_lolbin_then_persistence_scenario(DEFENDER_EVENTS, SIMULATOR_SEED, IDENTITIES, DEVICES, SIMULATOR_INJECT_SCENARIO_AT)
    MERAKI_EVENTS = inject_malicious_file_then_alert_scenario(MERAKI_EVENTS, SIMULATOR_SEED, IDENTITIES, DEVICES, SIMULATOR_INJECT_SCENARIO_AT)
    MERAKI_SYSLOG_LINES = inject_lateral_scan_scenario(MERAKI_SYSLOG_LINES, SIMULATOR_SEED, IDENTITIES, DEVICES, SIMULATOR_INJECT_SCENARIO_AT)
    MERAKI_SYSLOG_LINES = inject_beaconing_scenario(MERAKI_SYSLOG_LINES, SIMULATOR_SEED, IDENTITIES, DEVICES, SIMULATOR_INJECT_SCENARIO_AT)
    MERAKI_SYSLOG_LINES = inject_known_bad_ip_scenario(MERAKI_SYSLOG_LINES, SIMULATOR_SEED, IDENTITIES, DEVICES, SIMULATOR_INJECT_SCENARIO_AT, load_known_bad_ip(SIMULATOR_SEED))

LIVE_INVENTORY = live.live_inventory(SIMULATOR_SEED, datetime.now(timezone.utc))

def _replay_page(items: list, cursor: str | None, limit: int):
    offset = int(cursor) if cursor else 0
    batch = items[offset:offset + limit]
    next_offset = offset + len(batch)
    return batch, str(next_offset) if next_offset < len(items) else None

def _page(source: str, items: list, cursor: str | None, limit: int):
    if SIMULATOR_MODE == "live":
        return live.page(source, cursor, limit, datetime.now(timezone.utc), LIVE_INVENTORY)
    return _replay_page(items, cursor, limit)

@app.get("/sim/ad/inventory")
def get_inventory():
    identities, devices, leases = LIVE_INVENTORY if SIMULATOR_MODE == "live" else (IDENTITIES, DEVICES, LEASES)
    return {"identities": identities, "devices": devices, "leases": leases}

@app.get("/sim/ad/events")
def get_events(cursor: str | None = None, limit: int = 100):
    batch, next_cursor = _page("ad", AD_EVENTS, cursor, limit)
    return {"events": batch, "next_cursor": next_cursor}

@app.get("/sim/defender/events")
def get_defender_events(cursor: str | None = None, limit: int = 100):
    batch, next_cursor = _page("defender", DEFENDER_EVENTS, cursor, limit)
    return {"events": batch, "next_cursor": next_cursor}

# mirrors GET /organizations/{organizationId}/appliance/security/events: bare array, next page via Link header.
# live mode always links a next page - the real API does too until you pass endingBefore
@app.get("/sim/meraki/api/v1/organizations/{organization_id}/appliance/security/events")
def get_meraki_security_events(organization_id: str, request: Request, response: Response, perPage: int = 100, startingAfter: str | None = None):
    batch, next_cursor = _page("meraki", MERAKI_EVENTS, startingAfter, perPage)
    if next_cursor:
        next_url = request.url.include_query_params(perPage=perPage, startingAfter=next_cursor)
        response.headers["Link"] = f"<{next_url}>; rel=next"
    return batch

# stand-in for a UDP 514 syslog receiver: the MX pushes lines, we page them
@app.get("/sim/meraki/syslog")
def get_meraki_syslog(cursor: str | None = None, limit: int = 100):
    batch, next_cursor = _page("meraki_syslog", MERAKI_SYSLOG_LINES, cursor, limit)
    return {"lines": batch, "next_cursor": next_cursor}
