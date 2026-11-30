from celery import Celery
from config import REDIS_URL, THREATFOX_REFRESH_MINUTES, URLHAUS_REFRESH_MINUTES, SYSMON_ADAPTER_REFRESH_MINUTES

celery_app = Celery("tip", broker=REDIS_URL, backend=REDIS_URL, include=["tasks"])

celery_app.conf.beat_schedule = {
    "refresh-threatfox-feed": {
        "task": "tasks.refresh_threatfox_feed",
        "schedule": THREATFOX_REFRESH_MINUTES * 60,
    },
    "refresh-urlhaus-feed": {
        "task": "tasks.refresh_urlhaus_feed",
        "schedule": URLHAUS_REFRESH_MINUTES * 60,
    },
    "run-sysmon-adapter": {
        "task": "tasks.run_sysmon_adapter",
        "schedule": SYSMON_ADAPTER_REFRESH_MINUTES * 60,
    },
}
