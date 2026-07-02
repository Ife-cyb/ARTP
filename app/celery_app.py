"""
Celery application configuration.

Initialises a Celery instance backed by Redis for both the message
broker and the result backend.  All task modules listed in
``include`` are scanned for ``@shared_task`` / ``@app.task`` decorators
at import time.
"""

from celery import Celery

from app.core.config import settings

# -------------------------------------------------------------------
# Redis connection
# -------------------------------------------------------------------
# Centralised in app.core.config (see Settings.redis_url). Defaults to the
# Docker Compose service name; override REDIS_URL for local development.
REDIS_URL = settings.redis_url

# -------------------------------------------------------------------
# Celery app
# -------------------------------------------------------------------
celery_app = Celery(
    "artp",
    broker=REDIS_URL,
    backend=REDIS_URL,
    include=[
        "app.tasks",
    ],
)

celery_app.conf.update(
    # Serialisation (note: Celery setting names use the "z" spelling)
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    # Timezone
    timezone="UTC",
    enable_utc=True,
    # Task execution limits
    task_time_limit=600,        # hard kill after 10 minutes
    task_soft_time_limit=540,   # raise SoftTimeLimitExceeded at 9 minutes
    # Result expiry — keep results for 1 hour so the frontend can poll
    result_expires=3600,
    # Acks late — only acknowledge a task once it has finished, so a
    # crashed worker will have the task re-queued.
    task_acks_late=True,
    worker_prefetch_multiplier=1,
)
