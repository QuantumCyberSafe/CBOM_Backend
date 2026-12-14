#!/bin/sh
# Container entrypoint: api | worker | beat | migrate | purge
set -eu
case "${1:-api}" in
  migrate)
    exec alembic upgrade head ;;
  api)
    if [ "${RUN_MIGRATIONS_ON_START:-false}" = "true" ]; then alembic upgrade head; fi
    exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers \
         --forwarded-allow-ips "${FORWARDED_ALLOW_IPS:-127.0.0.1}" --no-server-header \
         --workers "${API_WORKERS:-2}" ;;
  worker)
    exec celery -A app.workers.celery_app:celery_app worker --loglevel "${LOG_LEVEL:-INFO}" \
         --concurrency "${WORKER_CONCURRENCY:-2}" --without-gossip --without-mingle ;;
  beat)
    exec celery -A app.workers.celery_app:celery_app beat --loglevel "${LOG_LEVEL:-INFO}" \
         --schedule /tmp/celerybeat-schedule ;;
  purge)
    exec python -m app.cli purge-expired ;;
  *)
    exec "$@" ;;
esac
