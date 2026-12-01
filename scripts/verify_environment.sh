#!/usr/bin/env bash
# scripts/verify_environment.sh -- Check Linux forensic environment readiness
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"

if [ -f ".env" ]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

echo "=== ForensicsOS Environment Verification (Linux) ==="

# 1. Python / venv
if [ -x ".venv/bin/python" ]; then
  PY=".venv/bin/python"
  echo "[OK] venv Python: $($PY --version)"
else
  PY="$(command -v python3 || true)"
  echo "[WARN] .venv not found; using system python: ${PY:-missing}"
fi

# 2. Core Python imports
if [ -n "${PY:-}" ]; then
  "$PY" -c "import django, watchdog, dpkt, yaml, dotenv; print('[OK] Core Python packages importable')"
  "$PY" -c "import pyudev; print('[OK] pyudev available')" || echo "[WARN] pyudev not installed (pip install -r requirements/linux.txt)"
fi

# 3. ADB
ADB_BIN="${ADB_PATH:-$(command -v adb || true)}"
if [ -n "$ADB_BIN" ] && [ -x "$ADB_BIN" ]; then
  echo "[OK] adb: $ADB_BIN ($("$ADB_BIN" version | head -n 1))"
else
  echo "[WARN] adb not found (install android-tools-adb or set ADB_PATH in .env)"
fi

# 4. tshark / dumpcap
TSHARK_BIN="${TSHARK_PATH:-$(command -v tshark || true)}"
DUMPCAP_BIN="${DUMPCAP_PATH:-$(command -v dumpcap || true)}"
echo "tshark:  ${TSHARK_BIN:-not found (install tshark)}"
echo "dumpcap: ${DUMPCAP_BIN:-not found (install wireshark-common)}"
if [ -n "$DUMPCAP_BIN" ] && command -v getcap >/dev/null 2>&1; then
  echo "dumpcap caps: $(getcap "$DUMPCAP_BIN" || echo 'none')"
fi

# 5. User groups
echo "Current groups: $(id -nG)"
echo "Recommended groups for unprivileged capture: wireshark, plugdev"
