#!/usr/bin/env bash
set -euo pipefail
BASE="$(cd "$(dirname "$0")/.." && pwd)"
exec python3 -I -B "$BASE/scripts/orbyflow-doctor.py" "$@"
