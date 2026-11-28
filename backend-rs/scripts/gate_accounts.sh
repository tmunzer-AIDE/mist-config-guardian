#!/usr/bin/env bash
# The phase 2 gate's own check: accounts written by the Python models are copied with `guardian gate-accounts`, the
# Python API and the Rust service are started on the original and the copy, and `guardian gate-compare` asks both
# the same questions as every account. Needs GUARDIAN_TEST_MONGODB_URL and a release build; scripts/check.sh --mongo
# runs it. GUARDIAN_PYTHON_BACKEND points at the Python backend when it is not ../backend.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${GUARDIAN_TEST_MONGODB_URL:?set GUARDIAN_TEST_MONGODB_URL}"
backend="$(cd "${GUARDIAN_PYTHON_BACKEND:-../backend}" && pwd)"
PY=(uv run --project "$backend" --frozen python)
guardian="${CARGO_TARGET_DIR:-target}/release/guardian"
primary="guardian_gate_primary_$$" shadow="guardian_gate_shadow_$$"
free_port() { "${PY[@]}" -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
python_port=$(free_port) rust_port=$(free_port)
export CREDENTIAL_ENCRYPTION_KEY=fixture-key-not-a-secret SECRET_KEY=gate-secret-key-not-a-secret-0123456789
export ENVIRONMENT=test GUARDIAN_ENABLED=false CORS_ORIGINS=http://localhost:4200 MONGODB_URL="$GUARDIAN_TEST_MONGODB_URL"
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  "${PY[@]}" -c "import pymongo, sys; c = pymongo.MongoClient(sys.argv[1]); [c.drop_database(d) for d in sys.argv[2:]]" \
    "$GUARDIAN_TEST_MONGODB_URL" "$primary" "$shadow" || true
}
trap cleanup EXIT
"${PY[@]}" tools/seed_python_accounts.py "$primary"
MONGODB_DB_NAME="$shadow" "$guardian" gate-accounts --primary-db "$primary"
MONGODB_DB_NAME="$primary" "${PY[@]}" -m uvicorn \
  --factory mist_config_guardian_backend.main:create_app --host 127.0.0.1 --port "$python_port" --log-level warning &
pids+=($!)
MONGODB_DB_NAME="$shadow" GUARDIAN_LISTEN="127.0.0.1:$rust_port" GUARDIAN_LOG=warn "$guardian" serve --role api &
pids+=($!)
for port in "$python_port" "$rust_port"; do
  for _ in $(seq 1 100); do
    curl -fsS -o /dev/null "http://127.0.0.1:$port/api/v1/health" 2>/dev/null && break
    sleep 0.2
  done
done
MONGODB_DB_NAME="$shadow" "$guardian" gate-compare \
  --python-url "http://127.0.0.1:$python_port" --rust-url "http://127.0.0.1:$rust_port"

# Both checks must also fail when the copy is wrong: a passkey whose key is damaged, and an account renamed on one side.
echo "== the checks refuse a damaged copy"
"${PY[@]}" -c "
import pymongo, sys
db = pymongo.MongoClient(sys.argv[1])[sys.argv[2]]
db.webauthn_credentials.update_one({}, {'\$set': {'public_key': 'AAAA'}})
db.users.update_one({'role': 'viewer'}, {'\$set': {'display_name': 'Renamed'}})
" "$GUARDIAN_TEST_MONGODB_URL" "$shadow"
expect_failure() {
  local status=0
  "$@" > /dev/null || status=$?
  [[ $status == 2 ]] || { echo "expected status 2 from: $*, got $status"; exit 1; }
}
MONGODB_DB_NAME="$shadow" expect_failure "$guardian" gate-accounts --primary-db "$primary" --check-only
MONGODB_DB_NAME="$shadow" expect_failure "$guardian" gate-compare \
  --python-url "http://127.0.0.1:$python_port" --rust-url "http://127.0.0.1:$rust_port"
echo "both refused it"
