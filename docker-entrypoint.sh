#!/usr/bin/env sh
set -eu

wait_for_db() {
  if [ -z "${DATABASE_URL:-}" ]; then
    echo "DATABASE_URL is not set; skipping database wait."
    return 0
  fi

  echo "Waiting for database..."
  python - <<'PY'
import os
import time
from urllib.parse import urlparse

import psycopg2

url = urlparse(os.environ["DATABASE_URL"])
deadline = time.time() + int(os.environ.get("DB_WAIT_TIMEOUT", "60"))
last_error = None

while time.time() < deadline:
    try:
        conn = psycopg2.connect(
            dbname=url.path.lstrip("/"),
            user=url.username,
            password=url.password,
            host=url.hostname,
            port=url.port or 5432,
            connect_timeout=3,
        )
        conn.close()
        print("Database is ready.")
        raise SystemExit(0)
    except Exception as exc:
        last_error = exc
        time.sleep(2)

raise SystemExit(f"Database was not ready before timeout: {last_error}")
PY
}

wait_for_redis() {
  if [ -z "${REDIS_URL:-}" ]; then
    echo "REDIS_URL is not set; skipping Redis wait."
    return 0
  fi

  echo "Waiting for Redis..."
  python - <<'PY'
import os
import socket
import time
from urllib.parse import urlparse

url = urlparse(os.environ["REDIS_URL"])
deadline = time.time() + int(os.environ.get("REDIS_WAIT_TIMEOUT", "60"))
host = url.hostname or "localhost"
port = url.port or 6379
last_error = None

while time.time() < deadline:
    try:
        with socket.create_connection((host, port), timeout=3):
            print("Redis is ready.")
            raise SystemExit(0)
    except OSError as exc:
        last_error = exc
        time.sleep(2)

raise SystemExit(f"Redis was not ready before timeout: {last_error}")
PY
}

run_migrations() {
  echo "Running Alembic migrations..."
  alembic upgrade head
  echo "Migrations complete."
}

if [ "${WAIT_FOR_DB:-1}" = "1" ]; then
  wait_for_db
fi

if [ "${WAIT_FOR_REDIS:-0}" = "1" ]; then
  wait_for_redis
fi

if [ "${1:-}" = "migrate" ]; then
  run_migrations
  exit 0
fi

if [ "${RUN_MIGRATIONS:-0}" = "1" ]; then
  run_migrations
fi

exec "$@"
