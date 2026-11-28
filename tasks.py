from celery_app import celery_app
from main import fetch_threatfox_iocs, ingest_threatfox_iocs

@celery_app.task(name="tasks.refresh_threatfox_feed")
def refresh_threatfox_feed(days: int = 1):
    iocs = fetch_threatfox_iocs(days=days)
    return ingest_threatfox_iocs(iocs)
