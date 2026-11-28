# backend-rs: the Rust backend for Mist Config Guardian

This is phase 0 of the Rust rewrite plan: the foundations and the proof that Rust reads, decrypts and hashes what the
Python backend wrote, byte for byte. It runs beside the Python backend on the same MongoDB and changes nothing in it.
The Python backend stays the system of record until cutover (phase 6).

## What is here

| Crate | What it holds |
| --- | --- |
| `guardian-core` | Pure code: the vault (AES-256-GCM, Python's contexts and key derivation), configuration hashes (`v2:` HMAC and the legacy SHA-256), canonical JSON identical to Python's `json.dumps`, secret protection and reveal, webhook payload hashes and signatures, and the object registry exported from Python. |
| `guardian-store` | Typed documents for all 24 collections, with Python's field names, defaults and indexes, and a round-trip checker. |
| `guardian-jobs` | The job queue (MongoDB collection `jobs`, leases, heartbeats, retries, a sweeper) and the scheduler (`job_schedules`, one winner per slot). This replaces Celery, beat and Redis. |
| `guardian-server` | The `guardian` binary: `serve` (API, runner and scheduler, or one role) and `verify-db` (the compatibility gate). |

## Running

```sh
cargo build --release
MONGODB_URL=mongodb://localhost:27017 MONGODB_DB_NAME=mist_config_guardian ./target/release/guardian serve
```

`serve --role api|worker|all` (or `GUARDIAN_ROLE`) picks what the process runs. It reads the Python environment
variables (`MONGODB_URL`, `MONGODB_DB_NAME`, `CREDENTIAL_ENCRYPTION_KEY`, `SECRET_KEY`, `API_V1_PREFIX`, `ENVIRONMENT`,
...) with the same defaults and production checks, plus:

| Variable | Default | Meaning |
| --- | --- | --- |
| `GUARDIAN_LISTEN` | `0.0.0.0:8000` | HTTP address |
| `GUARDIAN_STATIC_DIR` | unset | Serve the built web application from here, with client-side routes falling back to `index.html` |
| `GUARDIAN_JOB_CONCURRENCY` | `4` | Jobs run at once |
| `GUARDIAN_JOB_LEASE_SECONDS` | `300` | A job whose runner stops renewing for this long is retried elsewhere |
| `GUARDIAN_SHUTDOWN_GRACE_SECONDS` | `30` | How long SIGTERM waits for running jobs |
| `GUARDIAN_LOG`, `GUARDIAN_LOG_FORMAT=json` | `info` | Log filter and format |

No Python periodic task is ported yet, so `serve` schedules nothing real: `src/schedules.rs` lists each Celery beat
entry with the phase that ports it. Only `/health` and `/ready` are served under the API prefix so far.

## The compatibility gate

```sh
MONGODB_URL=... MONGODB_DB_NAME=... CREDENTIAL_ENCRYPTION_KEY=... ./target/release/guardian verify-db [--limit N] [--json report.json]
```

It writes nothing. It checks that every document of every collection reads into its Rust type and back without
losing or changing a field, that every declared index exists, that every stored credential and protected value
decrypts, that every stored configuration hash recomputes, and that every webhook receipt decrypts, hashes and
re-serializes identically. It exits 2 when the gate fails. The report prints counts and field paths, never values.

## Compatibility contracts

These are the details where an ordinary Rust implementation would differ from Python and silently break stored data.
Each one has a test.

- `json.dumps` with `ensure_ascii`: DEL (0x7f) is escaped, characters outside the BMP become surrogate pairs.
- Floats are written as Python's `repr`: ryu digits (ties to even), scientific notation below 1e-4 and from 1e16,
  written `1e-05` and `1e+16`. `serde_json` needs `float_roundtrip`.
- PyMongo writes an `int` as Int32 when it fits, otherwise Int64. Pydantic writes `None` as null. Beanie stores UUIDs
  as BSON Binary subtype 4. Legacy `cloud_region` values `global` and `europe` read as `global_01` and `emea_01`.
- Vault: key SHA-256(`CREDENTIAL_ENCRYPTION_KEY`), AAD `mist-config-guardian:{context}:v1`, stored as `v1:` and
  urlsafe base64. Legacy contexts are tried where Python tries them.
- Configuration hashes are taken over plaintext, so protected values are revealed first. Restored versions hash
  Mist's read-back, masks included, so a mismatch there is expected and tolerated by the gate.

## Tests

```sh
scripts/check.sh                                                   # format, lint, unit, golden, Python comparison
GUARDIAN_TEST_MONGODB_URL=mongodb://localhost:27017 scripts/check.sh --mongo   # plus queue, kill test and fixture gate
```

The Python comparison re-exports the registry from the Python code and requires it to match
`crates/guardian-core/data/registry.json`, and generates fresh golden values with the Python code
(`tools/gen_golden.py`) that the Rust tests must pass. `tools/seed_python_fixtures.py` writes every collection through
the Python models for the gate. `ci/backend-rs.yml` runs all of it on GitHub Actions once copied to `.github/workflows/`.

## Image

```sh
docker build -f backend-rs/Dockerfile --target service .   # from the repository root
docker build -f backend-rs/Dockerfile --target with-ui .   # also serves the Angular application
```
