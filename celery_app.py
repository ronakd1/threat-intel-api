from celery import Celery
from config import REDIS_URL, THREATFOX_REFRESH_MINUTES

celery_app = Celery("tip", broker=REDIS_URL, backend=REDIS_URL, include=["tasks"])

celery_app.conf.beat_schedule = {
    "refresh-threatfox-feed": {
        "task": "tasks.refresh_threatfox_feed",
        "schedule": THREATFOX_REFRESH_MINUTES * 60,
    }
}
