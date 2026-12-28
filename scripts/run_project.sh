#!/usr/bin/env bash
# scripts/run_project.sh -- Run ForensicsOS (dev or gunicorn prod mode)
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"

if [ -f ".env" ]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

PY="$PROJECT_ROOT/.venv/bin/python"
if [ ! -x "$PY" ]; then
  PY="python3"
fi

MODE="${1:-dev}"
PORT="${PORT:-8000}"
COLLECTORS="${COLLECTORS:-file}"

if [ "$MODE" = "prod" ]; then
  echo "Starting ForensicsOS web server via gunicorn on 127.0.0.1:$PORT ..."
  "$PY" manage.py collectstatic --noinput
  exec "$PROJECT_ROOT/.venv/bin/gunicorn" \
    --bind "127.0.0.1:$PORT" \
    --workers "${GUNICORN_WORKERS:-3}" \
    forensics_core.wsgi:application
else
  echo "Starting ForensicsOS dev orchestrator (collectors=$COLLECTORS, port=$PORT) ..."
  exec "$PY" main.py --collectors "$COLLECTORS" --port "$PORT"
fi
