#!/usr/bin/env bash
# scripts/install_requirements.sh -- Create .venv and install Linux + dev requirements
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"

PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "ERROR: $PYTHON_BIN not found. Install Python 3.12+." >&2
  exit 1
fi

if [ ! -d ".venv" ]; then
  echo "Creating virtual environment in $PROJECT_ROOT/.venv ..."
  "$PYTHON_BIN" -m venv .venv
fi

.venv/bin/python -m pip install --upgrade pip
.venv/bin/pip install -r requirements/linux.txt -r requirements/dev.txt

if [ ! -f ".env" ] && [ -f ".env.example" ]; then
  cp .env.example .env
  echo "Created .env from .env.example (customize DJANGO_SECRET_KEY and FORENSICS_API_TOKEN)"
fi

echo "Running Django migrations..."
.venv/bin/python manage.py migrate --noinput

echo "Done. Run 'make test' or './scripts/verify_environment.sh' next."
