from celery import Celery
from config import REDIS_URL, THREATFOX_REFRESH_MINUTES, URLHAUS_REFRESH_MINUTES, SYSMON_ADAPTER_REFRESH_MINUTES, ABUSEIPDB_BLACKLIST_REFRESH_MINUTES, MALWAREBAZAAR_REFRESH_MINUTES, SPAMHAUS_REFRESH_MINUTES, AD_CONNECTOR_REFRESH_MINUTES, DEFENDER_CONNECTOR_REFRESH_MINUTES, MERAKI_CONNECTOR_REFRESH_MINUTES

celery_app = Celery("tip", broker=REDIS_URL, backend=REDIS_URL, include=["tasks"])

celery_app.conf.beat_schedule = {
    "refresh-threatfox-feed": {
        "task": "tasks.refresh_threatfox_feed",
        "schedule": THREATFOX_REFRESH_MINUTES * 60,
    },
    "refresh-abuseipdb-blacklist": {
        "task": "tasks.refresh_abuseipdb_blacklist",
        "schedule": ABUSEIPDB_BLACKLIST_REFRESH_MINUTES * 60,
    },
    "refresh-malwarebazaar-feed": {
        "task": "tasks.refresh_malwarebazaar_feed",
        "schedule": MALWAREBAZAAR_REFRESH_MINUTES * 60,
    },
    "refresh-spamhaus-feed": {
        "task": "tasks.refresh_spamhaus_feed",
        "schedule": SPAMHAUS_REFRESH_MINUTES * 60,
    },
    "refresh-urlhaus-feed": {
        "task": "tasks.refresh_urlhaus_feed",
        "schedule": URLHAUS_REFRESH_MINUTES * 60,
    },
    "run-sysmon-adapter": {
        "task": "tasks.run_sysmon_adapter",
        "schedule": SYSMON_ADAPTER_REFRESH_MINUTES * 60,
    },
    "poll-ad-connector": {
        "task": "tasks.poll_ad_connector",
        "schedule": AD_CONNECTOR_REFRESH_MINUTES * 60,
    },
    "poll-defender-connector": {
        "task": "tasks.poll_defender_connector",
        "schedule": DEFENDER_CONNECTOR_REFRESH_MINUTES * 60,
    },
    "poll-meraki-connector": {
        "task": "tasks.poll_meraki_connector",
        "schedule": MERAKI_CONNECTOR_REFRESH_MINUTES * 60,
    },
    "poll-meraki-syslog": {
        "task": "tasks.poll_meraki_syslog",
        "schedule": MERAKI_CONNECTOR_REFRESH_MINUTES * 60,
    },
    # an interval, not a crontab: beat skips a missed 03:00 run entirely
    "prune-events": {
        "task": "tasks.prune_events",
        "schedule": 3600,
    },
}
