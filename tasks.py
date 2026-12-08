from celery_app import celery_app
from main import fetch_threatfox_iocs, ingest_threatfox_iocs, fetch_urlhaus_urls, ingest_urlhaus_urls, fetch_abuseipdb_blacklist, ingest_abuseipdb_blacklist, fetch_malwarebazaar_recent, ingest_malwarebazaar_entries, fetch_spamhaus_drop, ingest_spamhaus_entries
from connectors import sync_ad_inventory, ADConnector, ingest_ad_events, DefenderConnector, ingest_defender_events, MerakiConnector, ingest_meraki_events, MerakiSyslogConnector, ingest_meraki_syslog_lines
from contextlib import contextmanager
from datetime import datetime, timezone
from sqlalchemy.engine import make_url
import redis
from config import EVENT_RETENTION_DAYS, DATABASE_URL, REDIS_URL
from database import get_or_create_connector_state, update_connector_cursor, record_connector_failure, prune_old_events
from rule_engine import evaluate_rules_for_event
import sysmon_adapter

# expires on its own so a worker killed mid-run can't wedge a task forever
LOCK_TTL_SECONDS = 900
_redis = redis.Redis.from_url(REDIS_URL)

# scoped to the database so dev (tip) and pytest (tip_test) never block each other on the shared redis
def _lock_key(name: str) -> str:
    return f"lock:{make_url(DATABASE_URL).database}:{name}"

# beat fires on a fixed interval whether or not the last run finished: stacked runs re-read the same
# backlog and hold every worker, so a second copy just skips
@contextmanager
def single_flight(name: str):
    lock = _redis.lock(_lock_key(name), timeout=LOCK_TTL_SECONDS, blocking=False)
    acquired = lock.acquire()
    try:
        yield acquired
    finally:
        if acquired:
            try:
                lock.release()
            except redis.exceptions.LockError:
                pass

@celery_app.task(name="tasks.refresh_threatfox_feed")
def refresh_threatfox_feed(days: int = 1):
    iocs = fetch_threatfox_iocs(days=days)
    return ingest_threatfox_iocs(iocs)

@celery_app.task(name="tasks.refresh_abuseipdb_blacklist")
def refresh_abuseipdb_blacklist():
    entries = fetch_abuseipdb_blacklist()
    return ingest_abuseipdb_blacklist(entries)

@celery_app.task(name="tasks.refresh_malwarebazaar_feed")
def refresh_malwarebazaar_feed():
    entries = fetch_malwarebazaar_recent()
    return ingest_malwarebazaar_entries(entries)

@celery_app.task(name="tasks.refresh_spamhaus_feed")
def refresh_spamhaus_feed():
    entries = fetch_spamhaus_drop()
    return ingest_spamhaus_entries(entries)

@celery_app.task(name="tasks.refresh_urlhaus_feed")
def refresh_urlhaus_feed(limit: int = 100):
    entries = fetch_urlhaus_urls(limit=limit)
    return ingest_urlhaus_urls(entries)

@celery_app.task(name="tasks.run_sysmon_adapter")
def run_sysmon_adapter():
    with single_flight("run_sysmon_adapter") as acquired:
        if not acquired:
            return {"skipped": "already running"}
        return sysmon_adapter.run()

def _poll(source: str, connector, ingest, before=None):
    with single_flight(f"poll:{source}") as acquired:
        if not acquired:
            return {"skipped": "already running"}
        return _poll_once(source, connector, ingest, before)

# a disabled connector isn't fetched at all; it resumes from its stored cursor when re-enabled
def _poll_once(source: str, connector, ingest, before=None):
    state = get_or_create_connector_state(source)
    if not state.enabled:
        return {"skipped": "disabled"}

    try:
        if before:
            before()
        batch = connector.fetch(state.cursor)
        # store and evaluate one at a time: a retry skips stored events as duplicates, so a failure must leave
        # at most the one in-flight event unevaluated, not the rest of the batch
        ingested = 0
        for raw_event in batch["events"]:
            for event in ingest([raw_event])["normalized_events"]:
                evaluate_rules_for_event(event)
                ingested += 1
    except Exception:
        record_connector_failure(source)
        raise

    update_connector_cursor(source, batch["next_cursor"] or state.cursor)
    # the celery result backend is json: counts only, never the ORM rows
    return {"fetched": len(batch["events"]), "ingested": ingested, "cursor": batch["next_cursor"]}

@celery_app.task(name="tasks.poll_ad_connector")
def poll_ad_connector():
    return _poll("ad", ADConnector(), ingest_ad_events, before=sync_ad_inventory)

@celery_app.task(name="tasks.poll_defender_connector")
def poll_defender_connector():
    return _poll("defender", DefenderConnector(), ingest_defender_events)

@celery_app.task(name="tasks.poll_meraki_connector")
def poll_meraki_connector():
    return _poll("meraki", MerakiConnector(), ingest_meraki_events)

@celery_app.task(name="tasks.poll_meraki_syslog")
def poll_meraki_syslog():
    return _poll("meraki_syslog", MerakiSyslogConnector(), ingest_meraki_syslog_lines)

@celery_app.task(name="tasks.prune_events")
def prune_events():
    return {"deleted": prune_old_events(EVENT_RETENTION_DAYS, datetime.now(timezone.utc))}
