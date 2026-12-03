#!/usr/bin/env bash
# The backend-rs test pipeline. Run from backend-rs/.
#
#   scripts/check.sh          format, lint, unit and golden tests
#   scripts/check.sh --mongo  also the MongoDB tests (needs GUARDIAN_TEST_MONGODB_URL)
#
# Set GUARDIAN_MIST_OPENAPI to a copy of the Mist OpenAPI specification to also check the relationship catalog.
#
# The golden data in crates/guardian-core/tests/data was recorded from the Python backend this service replaced, before
# that backend was removed from the repository; the tests hold the Rust code to it. Git history up to v0.9.4 has the
# Python code and the tools that generated it.
set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf '\n== %s\n' "$*"; }

step "format"
cargo fmt --all --check

step "lint"
cargo clippy --workspace --all-targets --locked -- -D warnings

if [[ -n "${GUARDIAN_MIST_OPENAPI:-}" ]]; then
  step "relationship catalog matches the Mist OpenAPI specification"
  python3 -I tools/check_catalog.py "$GUARDIAN_MIST_OPENAPI"
fi

step "unit and golden tests"
env -u GUARDIAN_TEST_MONGODB_URL cargo test --workspace --locked

if [[ "${1:-}" == "--mongo" ]]; then
  : "${GUARDIAN_TEST_MONGODB_URL:?set GUARDIAN_TEST_MONGODB_URL for --mongo}"
  step "MongoDB tests: queue, scheduler, kill, webhooks, capture, monitoring, the API and the read model"
  cargo test --workspace --locked -- --test-threads 2
fi
step "all checks passed"
