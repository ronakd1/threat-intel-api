from celery_app import celery_app
from main import fetch_threatfox_iocs, ingest_threatfox_iocs, fetch_urlhaus_urls, ingest_urlhaus_urls, fetch_abuseipdb_blacklist, ingest_abuseipdb_blacklist, fetch_malwarebazaar_recent, ingest_malwarebazaar_entries, fetch_spamhaus_drop, ingest_spamhaus_entries
from connectors import sync_ad_inventory, ADConnector, ingest_ad_events, DefenderConnector, ingest_defender_events, MerakiConnector, ingest_meraki_events, MerakiSyslogConnector, ingest_meraki_syslog_lines
from database import get_or_create_connector_state, update_connector_cursor
from rule_engine import evaluate_rules_for_event
import sysmon_adapter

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
    return sysmon_adapter.run()

@celery_app.task(name="tasks.poll_ad_connector")
def poll_ad_connector():
    sync_ad_inventory()

    state = get_or_create_connector_state("ad")
    connector = ADConnector()
    batch = connector.fetch(state.cursor)

    result = ingest_ad_events(batch["events"])
    for event in result["normalized_events"]:
        evaluate_rules_for_event(event)

    update_connector_cursor("ad", batch["next_cursor"] or state.cursor)
    return result

@celery_app.task(name="tasks.poll_defender_connector")
def poll_defender_connector():
    state = get_or_create_connector_state("defender")
    connector = DefenderConnector()
    batch = connector.fetch(state.cursor)

    result = ingest_defender_events(batch["events"])
    for event in result["normalized_events"]:
        evaluate_rules_for_event(event)

    update_connector_cursor("defender", batch["next_cursor"] or state.cursor)
    return result

@celery_app.task(name="tasks.poll_meraki_connector")
def poll_meraki_connector():
    state = get_or_create_connector_state("meraki")
    connector = MerakiConnector()
    batch = connector.fetch(state.cursor)

    result = ingest_meraki_events(batch["events"])
    for event in result["normalized_events"]:
        evaluate_rules_for_event(event)

    update_connector_cursor("meraki", batch["next_cursor"] or state.cursor)
    return result

@celery_app.task(name="tasks.poll_meraki_syslog")
def poll_meraki_syslog():
    state = get_or_create_connector_state("meraki_syslog")
    batch = MerakiSyslogConnector().fetch(state.cursor)

    result = ingest_meraki_syslog_lines(batch["events"])
    for event in result["normalized_events"]:
        evaluate_rules_for_event(event)

    update_connector_cursor("meraki_syslog", batch["next_cursor"] or state.cursor)
    return result
