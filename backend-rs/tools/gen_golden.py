"""Write golden test values for the Rust core with the real Python backend code.

Run from backend-rs/ with the Python backend's environment:

    uv run --project ../backend python tools/gen_golden.py crates/guardian-core/tests/data

The values are random but seeded, so a rerun writes the same configurations (ciphertexts differ: nonces are random).
Every file uses the test key below, never a deployment key.
"""

import base64
import hashlib
import hmac
import json
import os
import random
import string
import sys
from pathlib import Path

TEST_KEY = "golden-test-key-not-a-secret"
os.environ["CREDENTIAL_ENCRYPTION_KEY"] = TEST_KEY

from mist_config_guardian_backend.config import get_settings  # noqa: E402
from mist_config_guardian_backend.security.credentials import CredentialVault  # noqa: E402
from mist_config_guardian_backend.snapshots.canonical import (  # noqa: E402
    configuration_hash,
    legacy_configuration_hash,
)
from mist_config_guardian_backend.snapshots.registry import ORG_OBJECTS, SITE_OBJECTS  # noqa: E402
from mist_config_guardian_backend.snapshots.secrets import protect_configuration  # noqa: E402

rnd = random.Random(20261128)
vault = CredentialVault(get_settings())

FLOATS = [0.0, -0.0, 1.0, 1.5, 0.1, 1e-5, 1e-4, 1.5e-7, 1e15, 1e16, 1.2345678e17, 123456789012345.6,
          9007199254740993.0, 5e-324, 1.7976931348623157e308, 2.5e22, 0.30000000000000004, -3.14, 100.0, 1e21,
          1e22, 0.001, 0.00012345, 33.333333333333336, 79912623107605.12, 695508364562579.2]
STRINGS = ["", "plain", "é à ü", "日本語", "emoji 😀 pair", "quote\" back\\ slash", "tab\tnl\ncr\r", "\x00\x01\x1f",
           "\x7f del", "  sep", "/slash", "<html>&", " nbsp", "﻿bom"]
KEYS = STRINGS + ["id", "name", "modified_time", "created_time", "last_seen", "Z", "a", "B", "10", "9", "ä",
                  "psk", "PSK", "password", "secret", "radius", "auth"]


def scalar():
    k = rnd.random()
    if k < 0.2:
        return rnd.choice(FLOATS)
    if k < 0.3:
        return rnd.uniform(-1e6, 1e6)
    if k < 0.35:
        return rnd.uniform(-1, 1) * 10 ** rnd.randint(-30, 30)
    if k < 0.5:
        return rnd.randint(-(2**63), 2**63 - 1)
    if k < 0.55:
        return rnd.randint(-1000, 1000)
    if k < 0.65:
        return rnd.choice([True, False, None])
    if k < 0.8:
        return rnd.choice(STRINGS)
    return "".join(rnd.choice(string.printable + "éß€😀 Ā￿") for _ in range(rnd.randint(0, 20)))


def value(depth=0):
    r = rnd.random()
    if depth > 4 or r < 0.3:
        return scalar()
    if r < 0.55:
        return [value(depth + 1) for _ in range(rnd.randint(0, 5))]
    return {rnd.choice(KEYS) + rnd.choice(["", "", str(rnd.randint(0, 9))]): value(depth + 1)
            for _ in range(rnd.randint(0, 6))}


def mapping():
    v = value()
    while not isinstance(v, dict):
        v = {"v": v}
    return v


def write(path, rows):
    with open(path, "w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=True, sort_keys=True) + "\n")


def main(out):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    ignored_sets = [[], ["modified_time", "created_time"], ["id", "modified_time"], ["created_time", "last_seen", "modified_time"]]

    rows = []
    for _ in range(3000):
        config = mapping()
        ignored = rnd.choice(ignored_sets)
        rows.append({"config": config, "ignored": ignored, "v2": configuration_hash(config, ignored_fields=ignored),
                     "legacy": legacy_configuration_hash(config, ignored_fields=ignored)})
    write(out / "hash.jsonl", rows)

    rows = []
    contexts = ["mist-api-credential", "service-token", "totp-secret", "ai-provider-key", "smtp-password",
                "webhook-payload:6a7d0b1c-0000-4000-8000-000000000001", "restore:6b0a093c2a5c3777066883fd",
                "snapshot:radius.0.password", "snapshot:é.😀"]
    for _ in range(1000):
        plain = "".join(rnd.choice(string.printable + "é😀Ā") for _ in range(rnd.randint(1, 80)))
        ctx = rnd.choice(contexts)
        rows.append({"ctx": ctx, "plain": plain, "enc": vault.encrypt_for_context(plain, context=ctx),
                     "fingerprint": vault.fingerprint(plain)})
    write(out / "vault.jsonl", rows)

    rows = []
    definitions = (*ORG_OBJECTS, *SITE_OBJECTS)
    for _ in range(500):
        definition = rnd.choice(definitions)
        config = mapping()
        config.setdefault("psk", rnd.choice(["", "hunter2", "日本"]))
        config.setdefault("radius", [{"secret": "s1"}, {"secret": ""}, {"password": ["not", "a", "string"]}])
        protected = protect_configuration(config, vault, sensitive_fields=definition.sensitive_fields)
        rows.append({"scope": definition.scope, "object_type": definition.key, "plain": config, "protected": protected,
                     "v2": configuration_hash(config, ignored_fields=definition.ignored_fields)})
    write(out / "protect.jsonl", rows)

    rows = []
    for _ in range(1000):
        event = mapping()
        body = json.dumps(event, ensure_ascii=rnd.random() < 0.5, indent=rnd.choice([None, 1]))
        parsed = json.loads(body)
        serialized = json.dumps(parsed, sort_keys=True, separators=(",", ":"))
        rows.append({"body": body, "serialized": serialized, "hash": hashlib.sha256(serialized.encode()).hexdigest()})
    write(out / "payload.jsonl", rows)

    rows = []
    for _ in range(200):
        body = os.urandom(rnd.randint(0, 200))
        secret = "".join(rnd.choice(string.ascii_letters + string.digits + "-_") for _ in range(43))
        rows.append({"body_b64": base64.b64encode(body).decode(), "secret": secret,
                     "v1": hmac.new(secret.encode(), body, hashlib.sha1).hexdigest(),
                     "v2": hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()})
    write(out / "signature.jsonl", rows)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "crates/guardian-core/tests/data")
