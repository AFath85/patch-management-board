#!/bin/sh
set -e
case "$1" in
  web)
    alembic upgrade head
    exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips='*' --no-server-header
    ;;
  worker)
    # warten, bis das Portal die Migrationen eingespielt hat
    i=0
    until alembic current 2>/dev/null | grep -q "(head)"; do
      i=$((i+1)); [ $i -gt 60 ] && echo "Datenbank nicht bereit" && exit 1
      sleep 2
    done
    exec python -m app.worker
    ;;
  *)
    exec "$@"
    ;;
esac
