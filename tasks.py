from celery_app import celery_app
from main import fetch_threatfox_iocs, ingest_threatfox_iocs, fetch_urlhaus_urls, ingest_urlhaus_urls
import sysmon_adapter

@celery_app.task(name="tasks.refresh_threatfox_feed")
def refresh_threatfox_feed(days: int = 1):
    iocs = fetch_threatfox_iocs(days=days)
    return ingest_threatfox_iocs(iocs)

@celery_app.task(name="tasks.refresh_urlhaus_feed")
def refresh_urlhaus_feed(limit: int = 100):
    entries = fetch_urlhaus_urls(limit=limit)
    return ingest_urlhaus_urls(entries)

@celery_app.task(name="tasks.run_sysmon_adapter")
def run_sysmon_adapter():
    return sysmon_adapter.run()
