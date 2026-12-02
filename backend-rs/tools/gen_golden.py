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
from mist_config_guardian_backend.webhooks.audits import (  # noqa: E402
    is_configuration_change,
    resolve_audit_target,
)
from mist_config_guardian_backend.webhooks.deployment import _EVENTS, normalize_deployment  # noqa: E402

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


AUDIT_VERBS = ["Add", "Create", "Delete", "Modify", "Remove", "Update", "update", "DELETE", "Rename", "Assign",
               "Accessed", "Logged in", "Started", "Enabled", "disabled", "Unassigned", "Packet Capture started"]
AUDIT_NOUNS = ["WLAN", "Site Settings", "Site", "Map", "Device", "Device Profile", "deviceprofile", "Network Template",
               "Org API Token", "MxCluster", "Psk Portal", "RF Template", "Zone", "Webhook", "Unknown Thing", "Org", "",
               "Sso Role", "Sec Policy", "Gateway Template", "Assetfilter", "Vbeacon", "wxtag"]
ID_FIELDS = ["wlan_id", "map_id", "device_id", "deviceprofile_id", "site_id", "admin_id", "audit_id", "org_id",
             "template_id", "nacrule_id", "unknown_id", "id", "mxedge_id", "sitegroup_id", "psk_id"]
UUIDS = ["978c48e6-6ef6-11e6-8bbf-02e208b2d34f", "None", "", "not-a-uuid", "{978C48E6-6EF6-11E6-8BBF-02E208B2D34F}",
         "978c48e66ef611e68bbf02e208b2d34f", "urn:uuid:978c48e6-6ef6-11e6-8bbf-02e208b2d34f", "978c48e6-6ef6"]


def audit_event():
    event = {}
    for _ in range(rnd.randint(0, 4)):
        field = rnd.choice(ID_FIELDS + ["object", "message", "timestamp", "admin_name"])
        if field == "object":
            event[field] = rnd.choice(["wlans", "maps", "settings", "devices", "nope", "", 7, None, "sites"])
        elif field == "message":
            event[field] = message()
        elif field == "timestamp":
            event[field] = rnd.uniform(1e9, 2e9)
        else:
            event[field] = rnd.choice(UUIDS + [None, 5, ["x"]])
    if rnd.random() < 0.7:
        event["message"] = message()
    return event


def message():
    verb, noun = rnd.choice(AUDIT_VERBS), rnd.choice(AUDIT_NOUNS)
    text = f"{verb} {noun}".strip()
    r = rnd.random()
    if r < 0.4:
        text += f' "{rnd.choice(["guest", "Update Test", "Delete me", "", "a \"b"])}"'
    elif r < 0.5:
        text += " " + rnd.choice(UUIDS) + " " + rnd.choice(["created", "deleted", "used"])
    elif r < 0.55:
        text += "\n"
    elif r < 0.6:
        text = "  " + text.lower() + "  "
    return text


def deployment_event():
    event = {"type": rnd.choice([*_EVENTS, "AP_RESTARTED", ""])}
    if rnd.random() < 0.2:
        event = {"event_type": event["type"]}
    for key in rnd.sample(["mac", "device_mac", "ap_mac"], rnd.randint(0, 2)):
        event[key] = rnd.choice(["5c5b35abcdef", "5C:5B:35:AB:CD:EF", "5c-5b-35-ab-cd-ef", "zz5b35abcdef", "", 12,
                                 "5c5b35abcde"])
    if rnd.random() < 0.8:
        event["site_id"] = rnd.choice(UUIDS + [None])
    for key in rnd.sample(["timestamp", "when", "occurred_at"], rnd.randint(0, 2)):
        event[key] = rnd.choice([rnd.uniform(1.6e9, 1.8e9), rnd.randint(1_600_000_000_000, 1_800_000_000_000),
                                 rnd.randint(1_600_000_000, 1_800_000_000), 0, -5, True, "1700000000",
                                 1e300, 253402300799.9999995, 1700000000.0000005, 1700000000123.4567])
    return event


def delivery():
    """A webhook body as Mist might send it, sometimes malformed."""
    topic = rnd.choice(["audits"] * 4 + ["device-events"] * 3 + ["alarms", "", None, 3])
    events = [rnd.choice([audit_event, deployment_event])() for _ in range(rnd.randint(1, 4))]
    for event in events:
        if rnd.random() < 0.5:
            event["id"] = rnd.choice(["evt-1", "evt-2", "", None, 7]) if rnd.random() < 0.3 else f"evt-{rnd.randint(0, 99)}"
        if rnd.random() < 0.2:
            event["audit_id"] = rnd.choice(["aud-1", "", None])
        if rnd.random() < 0.1:
            event["org_id"] = rnd.choice(["org-1", "org-2", None, 5])
    if rnd.random() < 0.1:
        events.append(rnd.choice([events[0], "not-an-object", 5]))
    payload = {"topic": topic}
    if topic is None:
        payload = {}
    if rnd.random() < 0.3:
        payload["org_id"] = rnd.choice(["org-1", "org-1", "org-2", None])
    if rnd.random() < 0.6:
        payload["events"] = events
    elif rnd.random() < 0.5:
        payload["events"] = []
        payload.update(events[0])
    else:
        payload.update(events[0])
    body = json.dumps(payload, ensure_ascii=rnd.random() < 0.5).encode()
    r = rnd.random()
    if r < 0.03:
        body = b"not json"
    elif r < 0.05:
        body = b"[1, 2]"
    elif r < 0.07:
        body = b"\xef\xbb\xbf" + body
    elif r < 0.12 and b": 0" in body:
        # json.loads reads -0 as the integer 0, which changes the payload hash if read as -0.0.
        body = body.replace(b": 0", b": -0", 1)
    return body


async def ingest_rows(count):
    """Run Python's ingestion service over generated deliveries, with the database replaced by a dict that keeps
    the unique deduplication index."""
    from types import SimpleNamespace  # noqa: PLC0415
    from unittest.mock import AsyncMock, MagicMock  # noqa: PLC0415

    from beanie import PydanticObjectId  # noqa: PLC0415
    from pymongo.errors import DuplicateKeyError  # noqa: PLC0415

    from mist_config_guardian_backend.models.organization import Organization, OrganizationStatus  # noqa: PLC0415
    from mist_config_guardian_backend.models.webhook import WebhookReceipt  # noqa: PLC0415
    from mist_config_guardian_backend.services import webhooks as service  # noqa: PLC0415
    from mist_config_guardian_backend.webhooks.signatures import SignatureVersion  # noqa: PLC0415

    secret = "golden-webhook-secret"
    organization_id = PydanticObjectId("6a0000000000000000000001")
    organization = Organization.model_construct(
        id=organization_id, mist_org_id="org-1", status=OrganizationStatus.VERIFIED,
        encrypted_webhook_secret=vault.encrypt_for_context(secret, context="webhook-signature:org-1"))
    Organization.get = AsyncMock(return_value=organization)
    collection = MagicMock()
    collection.update_one = AsyncMock()
    Organization.get_pymongo_collection = classmethod(lambda _cls: collection)
    WebhookReceipt.get_pymongo_collection = classmethod(lambda _cls: AsyncMock())
    rows = []
    for _ in range(count):
        seen, stored = set(), []

        async def insert(receipt, seen=seen, stored=stored):
            key = (receipt.topic, receipt.event_id, receipt.payload_hash)
            if key in seen:
                raise DuplicateKeyError("duplicate")
            seen.add(key)
            receipt.id = PydanticObjectId()
            stored.append(receipt)
            return receipt

        WebhookReceipt.insert = insert
        body = delivery()
        version = rnd.choice([SignatureVersion.V1, SignatureVersion.V2])
        digest = hashlib.sha256 if version is SignatureVersion.V2 else hashlib.sha1
        signature = hmac.new(secret.encode(), body, digest).hexdigest()
        if rnd.random() < 0.05:
            signature = "0" * len(signature)
        elif rnd.random() < 0.1:
            signature = " " + signature.upper() + "\t"
        row = {"body_b64": base64.b64encode(body).decode(), "signature": signature, "version": version.value}
        try:
            result = await service.WebhookIngestionService(vault).ingest(
                organization_id, body=body, signature=signature, signature_version=version, source_ip="10.0.0.1")
            row["result"] = {"accepted": len(result.receipt_ids), "duplicates": result.duplicate_count,
                             "ignored": result.ignored_count}
        except (service.WebhookPayloadError, service.WebhookSignatureError) as error:
            row["error"] = {"kind": type(error).__name__, "message": str(error)}
        row["receipts"] = [
            {"topic": r.topic, "event_id": r.event_id, "audit_id": r.audit_id, "payload_hash": r.payload_hash,
             "signature_version": r.signature_version, "status": r.status.value, "source_ip": r.source_ip,
             "deployment": None if r.deployment is None else r.deployment.model_dump(mode="json")}
            for r in stored
        ]
        rows.append(row)
    return rows


def target_row(target):
    if target is None:
        return None
    return {"key": target.definition.key, "scope": target.definition.scope, "object_id": target.object_id,
            "site_id": target.site_id, "deleted": target.deleted, "object_name": target.object_name,
            "definitions": [d.key for d in target.definitions]}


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

    import bson  # noqa: PLC0415
    from bson.codec_options import CodecOptions, DatetimeConversion  # noqa: PLC0415

    as_ms = CodecOptions(datetime_conversion=DatetimeConversion.DATETIME_MS)
    rows = []
    for _ in range(3000):
        event = audit_event()
        rows.append({"event": json.dumps(event), "target": target_row(resolve_audit_target(event)),
                     "configuration_change": is_configuration_change(event)})
    write(out / "audits.jsonl", rows)

    rows = []
    for _ in range(2000):
        event = deployment_event()
        topic = rnd.choice(["device-events", "device-events", "device-events", "audits", "alarms"])
        signal = normalize_deployment(topic, event)
        expected = None
        if signal is not None:
            expected = signal.model_dump(mode="json")
            occurred = None
            if signal.occurred_at is not None:
                occurred = bson.decode(bson.encode({"d": signal.occurred_at}), codec_options=as_ms)["d"]
            expected["occurred_at_ms"] = None if occurred is None else int(occurred)
            del expected["occurred_at"]
        rows.append({"topic": topic, "event": json.dumps(event), "signal": expected})
    write(out / "deployment.jsonl", rows)

    import asyncio  # noqa: PLC0415

    write(out / "ingest.jsonl", asyncio.run(ingest_rows(1500)))
    write(out / "diff.jsonl", diff_rows(1000))
    write(out / "approvals.jsonl", approval_rows(300))
    write(out / "agent_schema.jsonl", action_rows(2000))
    write(out / "ai_evidence.jsonl", evidence_rows(600))
    write(out / "ai_summary.jsonl", summary_rows(1500))
    write(out / "guardian_change.jsonl", guardian_change_rows(450))
    write(out / "guardian_impact.jsonl", guardian_impact_rows(600))
    write(out / "guardian_contracts.jsonl", guardian_contract_rows(3600))
    write(out / "guardian_registry.jsonl", guardian_registry_rows(150))
    write(out / "guardian_ledger.jsonl", guardian_ledger_rows(350))
    write(out / "guardian_reader.jsonl", guardian_reader_rows(260))
    write(out / "guardian_plugins.jsonl", guardian_plugin_rows(400))
    write(out / "guardian_agent.jsonl", guardian_agent_rows(250))
    write(out / "guardian_composition.jsonl", guardian_composition_rows(700))
    write(out / "guardian_report.jsonl", guardian_report_rows(250))
    write(out / "guardian_repository.jsonl", guardian_repository_rows(1160))


def action_rows(count):
    """Candidate answers to the agent's action schema, near the valid shapes, and whether Python accepts each."""
    from mist_config_guardian_backend.guardian.agent_schema import (  # noqa: PLC0415
        ACTION_SCHEMA,
        ACTION_SCHEMA_VERSION,
        action_error,
        capability_fingerprint,
        probe_request,
        validates_as_action,
    )

    rng = random.Random(20261130)
    bands = ["none", "info", "warning", "critical"]
    texts = ["", "x", "é", "😀", "a" * 499, "a" * 500, "a" * 501, "😀" * 500, "😀" * 501, "a" * 64, "a" * 65,
             "a" * 32, "a" * 33, "a" * 2000, "a" * 2001, "é" * 2000, "\n", " "]
    ids = ["E1", "E9", "E10", "E999999", "E1000000", "E0", "E01", "e1", "E", "E1\n", "E1\n\n", "\nE1", "E1 ", "E١",
           "E１", 1, None]
    junk = [None, True, False, 0, 1, 1.5, "", "none", "call", "report", [], {}, ["E1"], {"a": 1}]

    short = [t for t in texts if len(t) < 30]

    def some(values):
        return rng.choice(values)

    def listed():
        """Text inside a list: the long boundary values only now and then, so the file stays small."""
        return some(texts) if rng.random() < 0.05 else some(short)

    def evidence():
        return [some(ids) if rng.random() < 0.3 else rng.choice(["E1", "E2", "E35"]) for _ in range(rng.choice([0, 1, 2, 19, 20, 21]))]

    def cited(name):
        item = {name: listed() if rng.random() < 0.3 else "ok", "impact": some(bands)}
        if rng.random() < 0.5:
            item["evidence"] = evidence()
        return item

    def call():
        action = {"action": "call", "tool": some(texts) if rng.random() < 0.3 else "mist_get_sle",
                  "arguments": rng.choice([{}, {"site_id": "s"}, {"a": [1, {"b": None}]}])}
        if rng.random() < 0.5:
            action["purpose"] = some(texts)
        return action

    def report():
        action = {"action": "report", "peak_impact": some(bands), "current_impact": some(bands),
                  "confidence": rng.choice(["low", "medium"]), "summary": some(texts) if rng.random() < 0.3 else "fine",
                  "evidence": evidence()}
        for key, make in (("findings", lambda: cited("text")), ("impacted_devices", lambda: cited("mac")),
                          ("gaps", listed)):
            if rng.random() < 0.5:
                action[key] = [make() for _ in range(rng.choice([0, 1, 3, 20, 21]))]
        return action

    def mutate(value, depth=0):
        if isinstance(value, dict) and value:
            key = rng.choice(list(value))
            choice = rng.random()
            if choice < 0.25:
                del value[key]
            elif choice < 0.45:
                value[rng.choice(["extra", "Action", "tool", "evidence", "findings", "confidence"])] = some(junk)
            elif choice < 0.8 and depth < 3:
                value[key] = mutate(value[key], depth + 1)
            else:
                value[key] = some(junk)
        elif isinstance(value, list) and value:
            index = rng.randrange(len(value))
            value[index] = mutate(value[index], depth + 1) if rng.random() < 0.6 else some(junk)
        else:
            value = some(junk)
        return value

    rows = []
    for _ in range(count):
        action = call() if rng.random() < 0.35 else report()
        for _ in range(rng.choice([0, 0, 1, 1, 2])):
            action = mutate(action)
        kind = rng.random()
        if kind < 0.85:
            content = json.dumps(action, ensure_ascii=rng.random() < 0.5)
        elif kind < 0.9:
            content = "```json\n" + json.dumps(action) + "\n```"
        elif kind < 0.95:
            content = json.dumps([action])
        else:
            content = "  " + json.dumps(action, indent=1) + "\n"
        row = {"content": content, "valid": validates_as_action(content)}
        try:
            parsed = json.loads(content)
        except ValueError:
            pass
        else:
            # The location the agent's schema_mismatch rejection names, from jsonschema's best_match.
            row["error"] = action_error(parsed)
        rows.append(row)
    rows.append({"schema": json.dumps(ACTION_SCHEMA, separators=(",", ":")), "version": ACTION_SCHEMA_VERSION,
                 "probe_request": probe_request(),
                 "fingerprints": [[url, model, capability_fingerprint(base_url=url, model=model)]
                                  for url, model in [("http://x/v1", "m"), ("https://api.example/v1/", "gpt-4o"),
                                                     ("http://127.0.0.1:8000///", "é 😀"), ("", "")]]})
    return rows


APPROVAL_TYPES = ["wlans", "sites", "networktemplates", "rftemplates", "WLANs", "devices", "maps", "psks", "İd", "ﬁ"]


def approval_rows(count):
    """Plans and policies with the digests and rules the approval service derives from them."""
    from datetime import UTC, datetime, timedelta  # noqa: PLC0415
    from types import SimpleNamespace  # noqa: PLC0415

    import bson  # noqa: PLC0415
    from bson import ObjectId  # noqa: PLC0415

    from mist_config_guardian_backend.models.approval import ApprovalPolicy  # noqa: PLC0415
    from mist_config_guardian_backend.models.restore import RestoreAction, RestoreMode  # noqa: PLC0415
    from mist_config_guardian_backend.services import approvals  # noqa: PLC0415

    rng = random.Random(41)
    ids = [ObjectId(f"65a1f0000000000000{n:06x}") for n in range(12)]

    def storable(value):
        # MongoDB cannot store a key holding a NUL byte, so a stored plan never has one.
        if isinstance(value, dict):
            return {key: storable(child) for key, child in value.items() if "\x00" not in key}
        if isinstance(value, list):
            return [storable(child) for child in value]
        return value

    def configuration():
        config = storable(mapping())
        if rng.random() < 0.5:
            plain = rng.choice(["hunter2", "日本", "x"])
            marker = {"$encrypted": vault.encrypt_for_context(plain, context="snapshot:psk")}
            if rng.random() < 0.7:
                marker["$fingerprint"] = vault.fingerprint(plain)
            config[rng.choice(["psk", "radius"])] = rng.choice([marker, [marker, {"x": marker}]])
        if rng.random() < 0.2:
            # json.dumps writes these with default=str. Dates as PyMongo decodes them: aware UTC, to the millisecond.
            moment = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(milliseconds=rng.randint(-10**12, 10**13))
            config[rng.choice(["when", "seen"])] = rng.choice([moment, moment.replace(microsecond=0), [moment]])
            config[rng.choice(["ref", "owner"])] = rng.choice([rng.choice(ids), {"id": rng.choice(ids)}])
        return config

    def action(order):
        fields = {
            "logical_object_id": rng.choice(ids), "source_version_id": rng.choice(ids), "order": order,
            "action": rng.choice(["create", "update", "update", "delete"]), "scope": rng.choice(["org", "site"]),
            "object_type": rng.choice(APPROVAL_TYPES), "object_name": rng.choice(STRINGS),
            "current_mist_id": rng.choice(["", "wlan-1", "日本"]), "site_mist_id": rng.choice([None, "site-1"]),
            "protected_configuration": configuration(),
            "expected_current_hash": rng.choice([None, "v2:abc", hashlib.sha256(b"x").hexdigest()]),
            "reason": rng.choice(["restore", "restore", "reference_rewrite"]),
            "status": rng.choice(["pending", "completed", "failed"]),
        }
        if rng.random() < 0.3:
            fields["reference_remap"] = storable({rng.choice(KEYS): rng.choice(STRINGS) for _ in range(rng.randint(1, 4))})
        if rng.random() < 0.2:
            fields["written_configuration"] = configuration()
        return RestoreAction(**fields)

    rows = []
    for _ in range(count):
        orders = rng.sample(range(40), rng.choice([0, 1, 2, 3, 5, 8, 12]))
        target = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(milliseconds=rng.randint(0, 10**11) * rng.choice([1, 1000]))
        # A Beanie document cannot be built without a database; the digests read only these attributes.
        operation = SimpleNamespace(
            organization_id=rng.choice(ids), requested_by=rng.choice(ids),
            mode=RestoreMode(rng.choice(["exact", "non_destructive"])),
            requested_version_ids=rng.sample(ids, rng.randint(0, 4)), target_at=target,
            actions=[action(order) for order in orders],
        )
        policy = ApprovalPolicy(
            enabled=rng.random() < 0.8, require_for_organization_scope=rng.random() < 0.7,
            require_for_exact_deletes=rng.random() < 0.7, object_count_threshold=rng.choice([None, 1, 2, 5, 25]),
            sensitive_object_types=rng.sample(["wlans", "SITES", "psks", "i̇d", "FI", "maps"], rng.randint(0, 3)),
        )
        operation_document = {
            "_id": ObjectId(), "organization_id": operation.organization_id, "requested_by": operation.requested_by,
            "mode": str(operation.mode), "requested_version_ids": operation.requested_version_ids,
            "target_at": operation.target_at, "actions": [item.model_dump(mode="python") for item in operation.actions],
        }
        rows.append({
            # BSON, so the order of every mapping survives as stored (the rows are written with sorted keys).
            "operation": base64.b64encode(bson.encode(operation_document)).decode(),
            "policy": policy.model_dump(mode="json"),
            "plan_hash": approvals.compute_plan_hash(operation.actions),
            "intent_hash": approvals.compute_intent_hash(operation),
            "action_signature": approvals.compute_action_signature(operation.actions),
            "triggered": [rule.model_dump(mode="json") for rule in
                          approvals.evaluate_approval_policy(policy, operation.actions, operation.mode)],
            "summary": approvals.plan_summary(operation),
            "delete_count": approvals.delete_count(operation),
        })
    return rows


DIFF_KEYS = ["id", "name", "mac", "port_id", "_id", "ssid", "vlan_id", "auth", "psk", "radius", "band_24", "band_5",
             "rf_template_id", "port-usages", "dhcpd_config", "networks", "notes", "modified_time", "created_time",
             "last_seen", "image1_url", "thumbnail_url", "Zeta", "alpha", "é", "a.b", "x[0]", "ünïcode", "power",
             "gateway", "enabled", "tags", "~/slash"]
DIFF_SCALARS = [0, 1, -1, 7, 1.0, 2.5, -0.0, 1e21, 1e-7, True, False, None, "", "on", "off", "Guest", "guest", "10",
                10, "True", "日本"]
DIFF_LONG = ["x" * 130, "日本語 " * 30]


def diff_scalar(rng):
    return rng.choice(DIFF_LONG) if rng.random() < 0.02 else rng.choice(DIFF_SCALARS)


def diff_secret(rng):
    secret = {"$encrypted": rng.choice(["v1:aaa", "v1:bbb", "v1:ccc"])}
    if rng.random() < 0.6:
        secret["$fingerprint"] = rng.choice(["f1", "f2", ""])
    if rng.random() < 0.1:
        secret["$encrypted"] = rng.choice([7, None, {"nested": 1}])
    return secret


def diff_value(rng, depth=0):
    r = rng.random()
    if depth > 2 or r < 0.35:
        return diff_scalar(rng)
    if r < 0.45:
        return diff_secret(rng)
    if r < 0.7:
        if rng.random() < 0.5:
            identity = rng.choice(["id", "_id", "name", "mac", "port_id", "missing"])
            return [{identity: rng.choice([f"k{i}", i, f"k{i}"]), "v": diff_value(rng, depth + 2)}
                    for i in range(rng.randint(0, 8))]
        return [diff_value(rng, depth + 1) for _ in range(rng.randint(0, 9))]
    return {rng.choice(DIFF_KEYS): diff_value(rng, depth + 1) for _ in range(rng.randint(0, 5))}


def diff_mutate(rng, value, depth=0):
    """A changed copy: values replaced, keys added and dropped, lists reordered, grown and shrunk."""
    r = rng.random()
    if r < 0.4:
        return value
    if r < 0.5:
        return diff_value(rng, depth)
    if isinstance(value, dict):
        out = {key: diff_mutate(rng, child, depth + 1) for key, child in value.items() if rng.random() > 0.15}
        for _ in range(rng.choice([0, 0, 1, 2])):
            out[rng.choice(DIFF_KEYS)] = diff_value(rng, depth + 1)
        return out
    if isinstance(value, list):
        if rng.random() < 0.3:
            return rng.sample(value, len(value))
        out = [diff_mutate(rng, child, depth + 1) for child in value]
        if rng.random() < 0.3:
            rng.shuffle(out)
        if out and rng.random() < 0.2:
            out.pop(rng.randrange(len(out)))
        if rng.random() < 0.2:
            out.append(diff_value(rng, depth + 1))
        return out
    return diff_scalar(rng) if rng.random() < 0.5 else value


def diff_rows(count):
    """The structured diff, its raw view and its JSON Patch for pairs of related configurations.

    The configurations are written as JSON text, so their own key order, which the diff follows, survives the
    sorted rows.
    """
    from mist_config_guardian_backend.services.diff import (  # noqa: PLC0415
        build_json_patch,
        count_document_lines,
        diff_configurations,
        redact_document,
    )

    rng = random.Random(20261129)
    rows = []
    for index in range(count):
        before = {rng.choice(DIFF_KEYS): diff_value(rng) for _ in range(rng.randint(0, 7))}
        if index % 4 == 0:
            identity = rng.choice(["id", "_id", "name", "mac", "port_id"])
            before["networks"] = [{identity: rng.choice([f"k{i}", i, float(i), i == 1]), "vlan": diff_scalar(rng),
                                   "psk": diff_secret(rng)} for i in range(rng.randint(1, 8))]
            if rng.random() < 0.5:
                # A second key that identifies the items too: the first in IDENTITY_KEYS order is the one used.
                for i, item in enumerate(before["networks"]):
                    item.setdefault("name", f"n{(i * 7) % 11}")
        after = diff_mutate(rng, before)
        if not isinstance(after, dict):
            after = {"replaced": after}
        if index % 7 == 0:
            before, after = after, before
        include_entries = rng.random() < 0.8
        sections = rng.choice([None, None, [], [rng.choice(DIFF_KEYS)], list(before)[:2]])
        max_entries = rng.choice([5000, 5000, 5000, 3, 1, 0])
        diff = diff_configurations(before, after, include_entries=include_entries, sections=sections,
                                   max_entries=max_entries)
        rows.append({"before": json.dumps(before), "after": json.dumps(after), "include_entries": include_entries, "sections": sections,
                     "max_entries": max_entries, "diff": diff.model_dump(mode="json", exclude={"from_version",
                                                                                              "to_version"}),
                     "patch": build_json_patch(before, after), "lines": count_document_lines(before, after),
                     "redacted": redact_document(after)})
    # A wide change, past the compact limit, and a long list reordered.
    wide_before = {f"k{i:02d}": i for i in range(30)} | {"tags": list(range(12)), "auth": {"psk": diff_secret(rng)}}
    wide_after = {f"k{i:02d}": i + 1 for i in range(0, 30, 2)} | {"tags": list(range(11, -1, -1)),
                                                                   "auth": {"psk": diff_secret(rng)}}
    for before, after in [(wide_before, wide_after), (wide_after, wide_before)]:
        diff = diff_configurations(before, after)
        rows.append({"before": json.dumps(before), "after": json.dumps(after), "include_entries": True, "sections": None,
                     "max_entries": 5000, "diff": diff.model_dump(mode="json", exclude={"from_version",
                                                                                        "to_version"}),
                     "patch": build_json_patch(before, after), "lines": count_document_lines(before, after),
                     "redacted": redact_document(after)})
    return rows



def evidence_rows(count):
    """What AI assistance sends about a comparison: the evidence at a given limit, and both prompts.

    The diffs are built like ``diff_rows``, every shape of entry list and section filter included, some wide enough
    to pass the evidence limit and some with a display value that still names a marker.
    """
    from mist_config_guardian_backend.services.ai_assist import (  # noqa: PLC0415
        _FOLLOWUP_SYSTEM_PROMPT,
        _SUMMARY_SYSTEM_PROMPT,
        MAX_EVIDENCE_ENTRIES,
        AiEvidenceError,
        build_evidence,
        build_followup_messages,
        build_summary_messages,
    )
    from mist_config_guardian_backend.services.diff import diff_configurations  # noqa: PLC0415

    def attempt(build):
        try:
            return {"text": build()}
        except AiEvidenceError as exc:
            return {"error": str(exc)}

    rng = random.Random(20261201)
    questions = ["What changed?", "Pourquoi « ça » a changé ?", "q" * 500, "tab\tnl\n \"quote\" back\\ 😀 \x7f",
                 "Is $encrypted sent?"]
    rows = [{"summary_system": _SUMMARY_SYSTEM_PROMPT, "followup_system": _FOLLOWUP_SYSTEM_PROMPT}]
    for index in range(count):
        before = {rng.choice(DIFF_KEYS): diff_value(rng) for _ in range(rng.randint(0, 7))}
        if index % 4 == 0:
            identity = rng.choice(["id", "name", "mac"])
            before["networks"] = [{identity: f"k{i % rng.randint(1, 8)}", "vlan": diff_scalar(rng),
                                   "psk": diff_secret(rng)} for i in range(rng.randint(1, 8))]
        if index % 15 == 0:
            before |= {f"w{i:03d}": rng.choice(DIFF_SCALARS) for i in range(rng.randint(100, 180))}
        after = diff_mutate(rng, before)
        if not isinstance(after, dict):
            after = {"replaced": after}
        if index % 15 == 0:
            after |= {f"w{i:03d}": rng.choice(DIFF_SCALARS) for i in range(0, 180, rng.choice([1, 2, 3]))}
        if rng.random() < 0.05:
            after[rng.choice(DIFF_KEYS)] = rng.choice(["$encrypted", "a $fingerprint b", "$Encrypted", "$finger"])
        if index % 7 == 0:
            before, after = after, before
        default = rng.random() < 0.5
        include_entries = True if default else rng.random() < 0.8
        sections = None if default else rng.choice([None, [], [rng.choice(DIFF_KEYS)], list(before)[:2]])
        max_entries = 5000 if default else rng.choice([5000, 3, 1, 0])
        limit = rng.choice([120, 120, 0, 1, 2, 5, 30])
        question = rng.choice(questions)
        diff = diff_configurations(before, after, include_entries=include_entries, sections=sections,
                                   max_entries=max_entries)
        row = {"before": json.dumps(before), "after": json.dumps(after), "include_entries": include_entries,
               "sections": sections, "max_entries": max_entries, "limit": limit, "question": question,
               "evidence": attempt(lambda diff=diff, limit=limit: json.dumps(
                   build_evidence(diff, limit=limit), separators=(",", ":"), default=str))}
        # The prompts repeat the evidence at its default limit, so they are kept where they add something.
        if limit != MAX_EVIDENCE_ENTRIES:
            row["summary"] = attempt(lambda diff=diff: build_summary_messages(diff)[1].content)
        if index % 25 == 0:
            row["followup"] = attempt(lambda diff=diff, question=question: build_followup_messages(diff, question)[1].content)
        rows.append(row)
    return rows


def summary_rows(count):
    """Provider answers to a summary request, near the asked-for JSON object, and what Python reads from each."""
    from mist_config_guardian_backend.services.ai_assist import parse_summary  # noqa: PLC0415

    rng = random.Random(20261202)
    texts = ["", " ", "\x1c\u3000 ", "Adds a guest VLAN.", "  padded summary \n", "\ufeffbom", "日本語の要約",
             "quote ' and \" both", "it's"]
    oddities = [None, 0, 1, -2, 0.0, 1.5, 1e16, 2.5e-5, True, False, [], [1, "a", None], {}, {"k": "v'", "n": [True]},
                "\x00ctl", "tab\tnl"]
    levels = ["info", "warn", "crit", "CRIT", "Info", " warn", "danger", "", None, 3, True, "İnfo", "ℹnfo"]
    refs = ["auth.psk", "", None, 5, ["x"], " vlan_id "]

    def text():
        return rng.choice(texts) if rng.random() < 0.7 else rng.choice(oddities)

    def flag():
        if rng.random() < 0.1:
            return rng.choice(oddities)
        item = {}
        for key, pick in (("level", lambda: rng.choice(levels)), ("text", text), ("ref", lambda: rng.choice(refs))):
            if rng.random() < 0.8:
                item[key] = pick()
        if rng.random() < 0.1:
            item["extra"] = rng.choice(oddities)
        return item

    rows = []
    for _ in range(count):
        r = rng.random()
        if r < 0.1:
            content = rng.choice(texts + ["not json {", "[1, 2]", "\"a string\"", "42", "null", "{\"summary\": "])
        else:
            payload = {}
            if rng.random() < 0.85:
                payload["summary"] = text()
            if rng.random() < 0.7:
                intent = [text() for _ in range(rng.randint(0, 5))]
                payload["intent"] = intent if rng.random() < 0.9 else rng.choice(oddities)
            if rng.random() < 0.7:
                flags = [flag() for _ in range(rng.randint(0, 5))]
                payload["flags"] = flags if rng.random() < 0.9 else rng.choice(oddities)
            if rng.random() < 0.1:
                payload["other"] = rng.choice(oddities)
            keys = list(payload)
            rng.shuffle(keys)
            payload = {key: payload[key] for key in keys}
            content = json.dumps(payload, ensure_ascii=rng.random() < 0.5, indent=rng.choice([None, None, 2]))
            if rng.random() < 0.2:
                content = rng.choice(["  ", "\n", "\x1c"]) + content + rng.choice(["", " \n", "\u3000"])
        summary, cards = parse_summary(content)
        rows.append({"content": content, "summary": summary, "cards": [card.model_dump() for card in cards]})
    return rows


def guardian_change_rows(count):
    """Guardian's change set for random audits of a few objects, and its bounded view at several budgets.

    Objects of every registry type and of unknown types, so each is compared under its own ignored fields; created
    and deleted objects; keys too long to name; walks cut at the entry cap; and identities that do not validate.
    Each model is written as ``pydantic_core.to_json`` writes it, so the byte budgets are compared exactly.
    """
    from pydantic import ValidationError  # noqa: PLC0415
    from pydantic_core import to_json  # noqa: PLC0415

    from mist_config_guardian_backend.guardian.change import ObjectChange, build_change_set, change_view  # noqa: PLC0415
    from mist_config_guardian_backend.guardian.evidence import BudgetError  # noqa: PLC0415

    rng = random.Random(20261203)
    types = [(item.scope, item.key) for item in ORG_OBJECTS + SITE_OBJECTS] + [("org", "unknown"), ("site", "made_up")]
    long_key = "k" * 129
    keys = DIFF_KEYS + ["read_only_url", "url", "portal_image", "thumbnail_url", "image2_url"]

    def configuration():
        config = {rng.choice(keys): diff_value(rng) for _ in range(rng.randint(0, 6))}
        if rng.random() < 0.05:
            config.setdefault("nested", {})
            if isinstance(config["nested"], dict):
                config["nested"][long_key] = rng.choice(DIFF_SCALARS)
        if rng.random() < 0.01:
            config[rng.choice([long_key, ""])] = 1
        if rng.random() < 0.05:
            # Every segment nameable, but the displayed path longer than a view shows.
            config["p" * rng.choice([89, 90, 100])] = {"q" * 110: rng.choice(DIFF_SCALARS)}
        return config

    def change(position):
        scope, object_type = rng.choice(types)
        before = configuration()
        after = diff_mutate(rng, before)
        if not isinstance(after, dict):
            after = {"replaced": after}
        r = rng.random()
        if r < 0.1:
            before = {}
        elif r < 0.2:
            after = {}
        odd = rng.random() < 0.08
        return {
            "logical_object_id": rng.choice(["x" * 129, ""]) if odd and rng.random() < 0.3 else
            f"lo{rng.randint(1, 6) if rng.random() < 0.05 else 9 - position}",
            "scope": scope,
            "object_type": object_type,
            "name": rng.choice(STRINGS + ["n" * 140, "Guest WLAN"]),
            "version": 0 if odd and rng.random() < 0.3 else rng.randint(1, 3),
            "before": json.dumps(before),
            "after": json.dumps(after),
            "site_id": rng.choice([None, "s1", ""] if odd else [None, "s1", "site-2"]),
            "device_mac": rng.choice([None, "aabbccddeeff", "AA:BB:CC:DD:EE:FF"] if odd else [None, "aabbccddeeff"]),
            "mist_id": rng.choice([None, "8c1a7c3e-0000-4000-8000-000000000001"]),
        }

    def wide():
        big = {f"k{i:04d}": i for i in range(5010)}
        before = {"big": big, "zz": 1, "aa": 2, "mid": {"x": 1}}
        after = {"big": {key: value + 1 for key, value in big.items()}, "zz": 2, "aa": 3, "mid": {"x": 2}}
        return {"logical_object_id": "lo-wide", "scope": "org", "object_type": "wlans", "name": "wide", "version": 1,
                "before": json.dumps(before), "after": json.dumps(after), "site_id": None, "device_mac": None,
                "mist_id": None}

    rows = []
    for index in range(count):
        changes = [change(position) for position in range(rng.randint(0, 6))]
        if index % 225 == 0:
            changes = [wide()]
        budget = rng.choice([6000, 6000, 2000, 600, 250, 80, 20])
        row = {"changes": changes, "budget": budget}
        objects = [ObjectChange(**(item | {"before": json.loads(item["before"]), "after": json.loads(item["after"])}))
                   for item in changes]
        try:
            change_set = build_change_set(objects)
        except (ValueError, ValidationError, IndexError):
            # IndexError: a configuration that is itself a secret marker changes at the empty path.
            row["set"] = None
        else:
            row["set"] = to_json(change_set).decode()
            try:
                row["view"] = to_json(change_view(change_set, budget=budget)).decode()
            except BudgetError:
                row["view"] = None
        rows.append(row)
    return rows


def guardian_impact_rows(count):
    """Digital-twin impact hints for random audits: objects of the types the rules map, and of others, created,
    deleted and modified at the configuration roots the rules name, at others and at none."""
    from pydantic import ValidationError  # noqa: PLC0415

    from mist_config_guardian_backend.guardian.change import ObjectChange, build_change_set  # noqa: PLC0415
    from mist_config_guardian_backend.guardian.impact_rules import agent_hints  # noqa: PLC0415

    rng = random.Random(20261204)
    types = [("org", "wlans"), ("site", "wlans"), ("org", "templates"), ("org", "nacrules"), ("org", "networks"),
             ("site", "settings"), ("org", "sites"), ("site", "devices"), ("org", "networktemplates"),
             ("org", "gatewaytemplates"), ("org", "sitetemplates"), ("site", "switchprofiles"),
             ("org", "hubprofiles"), ("org", "rftemplates"), ("site", "maps"), ("org", "made_up")]
    roots = ["networks", "org_networks", "other_ip_configs", "ip_configs", "ip_config", "port_usages", "port_config",
             "local_port_config", "port_config_overwrite", "stp_config", "dhcpd_config", "dhcp_snooping",
             "ospf_config", "ospf_areas", "bgp_config", "radius_config", "mist_nac", "extra_routes",
             "extra_routes6", "switch_matching", "networktemplate_id", "gatewaytemplate_id", "sitetemplate_id",
             "switch", "gateway", "vars", "ssid", "name", "notes", "enabled", "auth"]

    def configuration():
        return {rng.choice(roots): rng.choice([1, "a", True, {"x": rng.randint(0, 3)}, [rng.randint(0, 3)]])
                for _ in range(rng.randint(0, 3))}

    def change(position):
        scope, object_type = rng.choice(types)
        before = configuration()
        after = dict(before)
        for _ in range(rng.randint(0, 2)):
            after[rng.choice(roots)] = rng.choice([2, "b", False, {"x": 9}])
        r = rng.random()
        if r < 0.15:
            before = {}
        elif r < 0.3:
            after = {}
        return {"logical_object_id": f"lo{position}", "scope": scope, "object_type": object_type,
                "name": "n", "version": rng.randint(1, 3), "before": json.dumps(before), "after": json.dumps(after),
                "site_id": "s1" if scope == "site" else None, "device_mac": None, "mist_id": None}

    rows = []
    for _ in range(count):
        changes = [change(position) for position in range(rng.randint(0, 5))]
        objects = [ObjectChange(**(item | {"before": json.loads(item["before"]), "after": json.loads(item["after"])}))
                   for item in changes]
        try:
            hints = agent_hints(build_change_set(objects))
        except (ValueError, ValidationError, IndexError):
            hints = None
        rows.append({"changes": changes, "hints": hints})
    return rows


GUARDIAN_ODD = ["", "E1", "E0", "E1\n", "E1234567", "O1", "O12", "A1", "A0", "x" * 129, "x" * 501, "core", "rule:dns",
                "rule:Dns", "mcp:get_stats", "mcp:9x", "monitoring", "deployment", "agent", "aabbccddeeff",
                "AABBCCDDEEFF", "aa:bb:cc:dd:ee:ff", None, 0, 1, 5, -1, 11, True, [], {}, "none", "info", "warning",
                "critical", "complete", "partial", "insufficient", "recovered", "unrecovered", "low", "medium",
                "2026-12-01T00:00:00Z", "2026-12-01T00:00:00.123456Z", "2026-12-01T00:00:00", "bad\x01line",
                "a" * 300, "a" * 301, "a" * 400, "a" * 401, "a" * 2001, "ok\n", "\x7f", "precondition", "observation",
                "anchor", "rule", "input", "not_exercised", "incomplete", "satisfied", "unsatisfied", "claimed",
                "excluded", "uncovered", "full", "digest", "error", "service_health", "configuration", ["E1"],
                ["E0"], [["auth", "psk"]], [[]], [["a" * 129]], [""]]


def guardian_contract_rows(count):
    """Guardian's contracts read from near-valid JSON in strict mode: whether each validates, and how it is written."""
    from pydantic import ValidationError  # noqa: PLC0415
    from pydantic_core import to_json  # noqa: PLC0415

    from mist_config_guardian_backend.guardian import contracts as c  # noqa: PLC0415

    rng = random.Random(20261204)
    bands = list(c.BANDS)

    def band():
        return rng.choice(bands)

    def mac():
        return rng.choice(["aabbccddeeff", "001122334455", "a0b1c2d3e4f5"])

    def ids(prefix, low=0, high=3):
        return [f"{prefix}{rng.randint(1, 30)}" for _ in range(rng.randint(low, high))]

    def target():
        return {key: value for key, value in (("device_mac", mac()), ("site_id", "s1"), ("port_id", "ge-0/0/1"),
                                               ("wlan_id", "w1")) if rng.random() < 0.5}

    def paths(low=1):
        return [rng.choice([["auth", "psk"], ["vlan_id"], ["port_usages", "trunk", "networks"]])
                for _ in range(rng.randint(low, 3))]

    def obligation():
        kind = rng.choice(["anchor", "deployment", "monitoring", "rule", "rule", "input", "monitoring"])
        core = kind in ("anchor", "deployment", "input")
        item = {"id": f"O{rng.randint(1, 40)}", "owner": "core" if core else rng.choice(["dns", "wlan-auth"]),
                "role": "precondition" if kind in ("anchor", "deployment") else "observation", "kind": kind,
                "target": target()}
        if kind in ("monitoring", "rule"):
            item |= {"change_ref": f"A{rng.randint(1, 9)}", "paths": paths()}
        if kind == "monitoring":
            item |= {"metric": rng.choice(["clients", "packet_loss"]),
                     "empty_policy": rng.choice(["not_exercised", "incomplete"])}
        return item

    def status():
        value = rng.choice(["satisfied", "not_exercised", "unsatisfied"])
        item = {"status": value, "evidence_ids": ids("E")}
        if value == "unsatisfied":
            item["reason"] = rng.choice(["No data", "Timed out reading the device"])
        return item

    def finding():
        return {"text": rng.choice(["Clients dropped", "日本語の所見"]), "severity": band(), "evidence_ids": ids("E")}

    def impact(peak):
        return {"mac": mac(), "severity": bands[rng.randint(0, bands.index(peak))], "evidence_ids": ids("E")}

    def conclusion():
        peak = band()
        return {"statuses": {f"O{rng.randint(1, 9)}": status() for _ in range(rng.randint(0, 3))}, "peak": peak,
                "current": bands[rng.randint(0, bands.index(peak))], "findings": [finding() for _ in range(rng.randint(0, 2))],
                "impacted_devices": [impact(peak) for _ in range(rng.randint(0, 2))], "gaps": ["No AP data"][: rng.randint(0, 1)]}

    def agent():
        if rng.random() < 0.3:
            return {"concluded": False, "reason": rng.choice(["Model timed out", "No provider"])}
        item = conclusion()
        del item["statuses"]
        return item | {"concluded": True, "confidence": rng.choice(["low", "medium"]), "summary": "Stable after the change.",
                       "evidence_ids": ids("E")}

    def evidence():
        source = rng.choice(["monitoring", "deployment", "rule:dns", "mcp:get_stats"])
        kind = {"monitoring": "service_health", "deployment": "deployment"}.get(source, rng.choice(["configuration", "reference"]))
        collection = rng.choice(["complete", "partial", "error"])
        item = {"id": f"E{rng.randint(1, 30)}", "source": source, "kind": kind, "title": "Client counts",
                "captured_at": rng.choice(["2026-12-01T10:00:00Z", "2026-12-01T10:00:00.250000Z"]),
                "collection": collection, "representation": rng.choice(["full", "digest"]),
                "payload": {"rows": [{"mac": mac(), "value": rng.choice(FLOATS + [3, -7, "x"])} for _ in range(rng.randint(0, 3))]}}
        if rng.random() < 0.5:
            item["window"] = {"start": "2026-12-01T09:00:00Z", "end": rng.choice(["2026-12-01T10:00:00Z", "2026-12-01T08:00:00Z"])}
        if rng.random() < 0.5:
            item["scope"] = {"site_ids": ["s1"], "device_macs": [mac()]}
        if collection == "error" or rng.random() < 0.3:
            item["detail"] = "Read failed"
        return item

    def ledger():
        resolution = rng.choice(["claimed", "excluded", "uncovered"])
        item = {"atom_id": f"A{rng.randint(1, 9)}", "target": target(), "resolution": resolution}
        if resolution == "claimed":
            item["obligation_ids"] = ids("O", 1)
        if resolution == "uncovered":
            item["uncovered_paths"] = paths(0)
        return item

    def verdict():
        peak = band()
        current = bands[rng.randint(0, bands.index(peak))]
        coverage = "complete" if current == "none" else rng.choice(["complete", "partial", "insufficient", "not_applicable"])
        return {"peak": peak, "current": current, "recovery": c.recovery_for(peak, current), "confidence": "low",
                "coverage": coverage, "sources": rng.sample(["monitoring", "deployment", "agent", "rule:dns"], rng.randint(0, 3)),
                "summary": "Composed.", "gaps": [{"source": rng.choice(["core", "agent"]), "text": "Partial data"}][: rng.randint(0, 1)],
                "impacted_devices": [{"mac": mac(), "site_id": "s1", "name": "AP-1", "peak": peak, "current": current}][: rng.randint(0, 1)],
                "impacted_devices_omitted": rng.randint(0, 3)}

    builders = {
        "Target": target,
        "ExpectedDevice": lambda: {"mac": mac(), "site_id": "s1", "device_type": rng.choice([None, "ap", "switch", "gateway"])},
        "Obligation": obligation,
        "Exclusion": lambda: {"owner": "dns", "change_ref": "A1", "paths": paths(), "target": target(), "reason": "Not used"},
        "ObligationStatus": status,
        "RulePlan": lambda: {"obligations": [obligation() for _ in range(rng.randint(0, 3))],
                             "incident_types": ["dns_failure"], "finding_kinds": []},
        "Evidence": evidence,
        "Finding": finding,
        "DeviceImpact": lambda: impact("critical"),
        "Conclusion": conclusion,
        "AgentConclusion": agent,
        "LedgerRow": ledger,
        "ChangeAtom": lambda: {"id": "A1", "logical_object_id": "lo1", "version": rng.randint(1, 3), "attribute": "auth",
                               "paths": paths(), "paths_complete": rng.random() < 0.8},
        "RunAnchor": lambda: {"changed_at": "2026-12-01T10:00:00Z", "source": rng.choice(["audit", "device_trigger", "receipt"])},
        "RunBudget": lambda: {"model_turns": rng.randint(0, 10), "mcp_calls": rng.randint(0, 7), "rule_reads": rng.randint(0, 8)},
        "CompactImpactedDevice": lambda: {"mac": mac(), "site_id": "s1", "peak": "warning", "current": rng.choice(bands)},
        "Gap": lambda: {"source": rng.choice(["core", "rule:dns", "mcp:x"]), "text": "Missing"},
        "Verdict": verdict,
    }

    def mutate(value):
        if not isinstance(value, dict):
            return value
        r = rng.random()
        if r < 0.45 or not value:
            return value
        key = rng.choice(list(value))
        if r < 0.55:
            return {k: v for k, v in value.items() if k != key}
        if r < 0.6:
            return value | {"unexpected": 1}
        if r < 0.75 and isinstance(value[key], (dict, list)):
            child = value[key]
            if isinstance(child, list) and child and isinstance(child[0], dict):
                index = rng.randrange(len(child))
                return value | {key: [*child[:index], mutate(child[index]), *child[index + 1:]]}
            return value | {key: mutate(child)}
        return value | {key: rng.choice(GUARDIAN_ODD)}

    obligation_base = {"id": "O1", "owner": "core", "role": "observation", "kind": "input", "target": {}}
    rule_base = {"id": "O2", "owner": "dns", "role": "observation", "kind": "rule", "change_ref": "A1",
                 "paths": [["auth"]], "target": {}}
    monitoring_base = rule_base | {"kind": "monitoring", "metric": "clients", "empty_policy": "incomplete"}
    verdict_base = {"peak": "none", "current": "none", "recovery": "none", "confidence": "low", "coverage": "complete",
                    "summary": ""}
    agent_base = {"concluded": True, "peak": "warning", "current": "info", "confidence": "low"}
    edges = [
        ("Obligation", obligation_base), ("Obligation", obligation_base | {"paths": [["a"]]}),
        ("Obligation", obligation_base | {"change_ref": "A1"}), ("Obligation", obligation_base | {"role": "precondition"}),
        ("Obligation", obligation_base | {"owner": "dns"}), ("Obligation", rule_base),
        ("Obligation", rule_base | {"empty_policy": "incomplete"}), ("Obligation", rule_base | {"paths": []}),
        ("Obligation", rule_base | {"change_ref": None}), ("Obligation", rule_base | {"role": "precondition"}),
        ("Obligation", monitoring_base), ("Obligation", monitoring_base | {"metric": None}),
        ("Obligation", monitoring_base | {"empty_policy": None}),
        ("Obligation", {"id": "O3", "owner": "core", "role": "precondition", "kind": "anchor", "target": {}}),
        ("Obligation", {"id": "O3", "owner": "dns", "role": "precondition", "kind": "deployment", "target": {}}),
        ("Obligation", {"id": "O3", "owner": "core", "role": "observation", "kind": "deployment", "target": {}}),
        ("Exclusion", {"owner": "dns", "change_ref": "A1", "paths": [], "target": {}, "reason": "x"}),
        ("Exclusion", {"owner": "dns", "change_ref": "A1", "paths": [["a"]], "target": {}, "reason": "x"}),
        ("RulePlan", {"obligations": [rule_base, rule_base]}), ("RulePlan", {"obligations": [obligation_base]}),
        ("RulePlan", {"obligations": [rule_base, monitoring_base | {"id": "O3"}]}),
        ("ObligationStatus", {"status": "satisfied", "reason": "x"}), ("ObligationStatus", {"status": "unsatisfied"}),
        ("Verdict", verdict_base), ("Verdict", verdict_base | {"coverage": "partial"}),
        ("Verdict", verdict_base | {"recovery": "recovered"}),
        ("Verdict", verdict_base | {"peak": "warning", "current": "info", "recovery": "recovered", "coverage": "partial"}),
        ("Verdict", verdict_base | {"peak": "warning", "current": "info", "recovery": "none", "coverage": "partial"}),
        ("Verdict", verdict_base | {"impacted_devices_omitted": -1}),
        ("Verdict", verdict_base | {"peak": "info", "current": "info", "coverage": "partial", "impacted_devices": [
            {"mac": "aabbccddeeff", "site_id": "s1", "peak": "warning", "current": "info"}]}),
        ("Verdict", verdict_base | {"peak": "warning", "current": "info", "recovery": "recovered", "coverage": "partial",
                                    "impacted_devices": [{"mac": "aabbccddeeff", "site_id": "s1", "peak": "warning",
                                                          "current": "info"}]}), ("Verdict", verdict_base | {"summary": "s" * 2001}),
        ("AgentConclusion", agent_base), ("AgentConclusion", agent_base | {"reason": "r"}),
        ("AgentConclusion", {"concluded": False, "reason": "r" * 300}),
        ("AgentConclusion", {"concluded": False, "reason": "r" * 301}),
        ("AgentConclusion", {"concluded": False, "reason": "line\nbreak"}),
        ("AgentConclusion", {"concluded": False, "reason": "r", "findings": [{"text": "t", "severity": "info"}]}),
        ("AgentConclusion", {"concluded": False, "reason": "r", "impacted_devices": [{"mac": "aabbccddeeff", "severity": "none"}]}),
        ("AgentConclusion", {"concluded": False, "reason": "r", "confidence": "low"}),
        ("AgentConclusion", agent_base | {"impacted_devices": [{"mac": "aabbccddeeff", "severity": "critical"}]}),
        ("AgentConclusion", agent_base | {"summary": "s" * 2001}),
        ("Conclusion", {"peak": "info", "impacted_devices": [{"mac": "aabbccddeeff", "severity": "warning"}]}),
        ("Evidence", {"id": "E1", "source": "rule:dns", "kind": "reference", "title": "t", "captured_at": "2026-12-01T00:00:00Z",
                      "collection": "error", "representation": "full"}),
        ("Evidence", {"id": "E1", "source": "rule:dns", "kind": "reference", "title": "t", "captured_at": "2026-12-01T00:00:00Z",
                      "collection": "complete", "representation": "full", "detail": "d" * 1001}),
        ("Evidence", {"id": "E1", "source": "monitoring", "kind": "reference", "title": "t", "captured_at": "2026-12-01T00:00:00Z",
                      "collection": "complete", "representation": "full"}),
        ("Evidence", {"id": "E1", "source": "rule:dns", "kind": "deployment", "title": "t", "captured_at": "2026-12-01T00:00:00Z",
                      "collection": "complete", "representation": "full"}),
        ("Evidence", {"id": "E1", "source": "rule:dns", "kind": "reference", "title": "t", "captured_at": "2026-12-01T00:00:00Z",
                      "collection": "complete", "representation": "full",
                      "window": {"start": "2026-12-01T00:00:00Z", "end": "2026-12-01T00:00:00Z"}}),
        ("LedgerRow", {"atom_id": "A1", "target": {}, "resolution": "excluded", "obligation_ids": ["O1"]}),
        ("LedgerRow", {"atom_id": "A1", "target": {}, "resolution": "claimed"}),
        ("LedgerRow", {"atom_id": "A1", "target": {}, "resolution": "claimed", "obligation_ids": ["O1"], "uncovered_paths": [["a"]]}),
        ("LedgerRow", {"atom_id": "A1", "target": {}, "resolution": "uncovered", "uncovered_paths": [["a"]]}),
        ("ChangeAtom", {"id": "A1", "logical_object_id": "l", "version": 0, "attribute": "a", "paths": [], "paths_complete": True}),
        ("RunBudget", {"model_turns": 11}), ("RunBudget", {"mcp_calls": 7, "rule_reads": 8, "model_turns": 10}),
        ("RunBudget", {"mcp_calls": 8}), ("RunBudget", {"rule_reads": -1}),
        ("CompactImpactedDevice", {"mac": "aabbccddeeff", "site_id": "s", "name": "n" * 128, "peak": "info", "current": "info"}),
        ("CompactImpactedDevice", {"mac": "aabbccddeeff", "site_id": "s", "name": "n" * 129, "peak": "info", "current": "info"}),
        ("CompactImpactedDevice", {"mac": "aabbccddeeff", "site_id": "s", "peak": "info", "current": "warning"}),
        ("Target", {"port_id": ""}), ("Target", {"wlan_id": "w" * 128}),
    ]
    rows = []
    for name, value in edges:
        text = json.dumps(value)
        try:
            model = getattr(c, name).model_validate_json(text, strict=True)
        except ValidationError:
            rows.append({"model": name, "input": text, "output": None})
        else:
            rows.append({"model": name, "input": text, "output": to_json(model).decode()})
    for text in ["", " ", "a\n\tb", " x ", "\x1c\x1d", "\u3000a\u3000", "a\x00b", "\x7f", "a" * 299, "a" * 300,
                 "a" * 301, "a" * 299 + " b", "é" * 400, "\u0085x\u00a0y"]:
        rows.append({"model": "bound_reason", "input": text, "output": c.bound_reason(text)})
    names = list(builders)
    for index in range(count):
        name = names[index % len(names)]
        text = json.dumps(mutate(builders[name]()))
        try:
            model = getattr(c, name).model_validate_json(text, strict=True)
        except ValidationError:
            rows.append({"model": name, "input": text, "output": None})
        else:
            rows.append({"model": name, "input": text, "output": to_json(model).decode()})
    return rows


def guardian_registry_rows(count):
    """Reservations and records against one attempt's evidence registry, the device mentions of what it kept, and
    MAC normalization."""
    from pydantic import ValidationError  # noqa: PLC0415
    from pydantic_core import to_json  # noqa: PLC0415

    from mist_config_guardian_backend.guardian.contracts import Evidence  # noqa: PLC0415
    from mist_config_guardian_backend.guardian.evidence import (  # noqa: PLC0415
        BudgetError,
        Bounded,
        EvidenceError,
        EvidenceRegistry,
        bounded,
        json_size,
        mentions_device,
        normalized_mac,
    )

    rng = random.Random(20261205)
    sources = ["monitoring", "deployment", "rule:dns", "rule:wlan-auth", "mcp:get_stats", "mcp:search_events"]
    macs = ["aabbccddeeff", "001122334455"]
    mac_forms = ["aabbccddeeff", "AA:BB:CC:DD:EE:FF", "aa-bb-cc-dd-ee-ff", "aabb.ccdd.eeff", "001122334455",
                 "00:11:22:33:44:5", "0011223344556", "g01122334455", "ＡＡbbccddeeff"]

    def nested(value, depth):
        for _ in range(depth):
            value = rng.choice([[value], {"n": value}])
        return value

    def payload(small=False):
        size = rng.choice([0, 10, 300, 1500, 3000, 3700, 3850, 4100, 6000] + ([0, 10] * 6 if small else []))
        blob = "".join(rng.choice("aé日😀\"\\\n") if rng.random() < 0.1 else "a" for _ in range(size))
        rows_ = [{"device": rng.choice(mac_forms), "value": rng.choice(FLOATS)} for _ in range(rng.randint(0, 3))]
        item = {"blob": blob, "rows": rows_}
        if rng.random() < 0.3:
            item["deep"] = nested(rng.choice(mac_forms), rng.randint(9, 14))
        return item

    rows = []
    for _ in range(count):
        registry = EvidenceRegistry()
        reserved = []
        ops = []
        # Half the registries draw on one family only, so its aggregate budget fills up.
        family = rng.choice(sources) if rng.random() < 0.5 else None
        for _ in range(rng.randint(1, 24) if family else rng.randint(1, 14)):
            if not reserved or rng.random() < 0.4:
                source = rng.choice(sources + ["agent", "rule:", "mcp:Bad"]) if rng.random() < 0.1 else family or rng.choice(sources)
                try:
                    evidence_id = registry.reserve(source)
                except ValidationError:
                    ops.append({"reserve": source, "result": None})
                else:
                    reserved.append((evidence_id, source))
                    ops.append({"reserve": source, "result": evidence_id})
                continue
            evidence_id, source = reserved[-1] if rng.random() < 0.6 else rng.choice(reserved)
            if rng.random() < 0.1:
                evidence_id = rng.choice(["E1", "E2", "E40", f"E{len(reserved) + 1}"])
            if rng.random() < 0.05:
                source = rng.choice(sources)
            kind = {"monitoring": "service_health", "deployment": "deployment"}.get(source.split(":")[0], "reference")
            item = {"id": evidence_id, "source": source, "kind": kind, "title": "Read",
                    "captured_at": "2026-12-01T10:00:00.000500Z", "collection": rng.choice(["complete", "partial"]),
                    "representation": "full", "payload": payload(small=family is not None and rng.random() < 0.5),
                    "scope": {"site_ids": [], "device_macs": rng.sample(macs, rng.randint(0, 1))}}
            text = json.dumps(item)
            try:
                evidence = Evidence.model_validate_json(text, strict=True)
            except ValidationError:
                ops.append({"record": text, "result": None})
                continue
            try:
                registry.record(evidence)
            except EvidenceError as exc:
                ops.append({"record": text, "result": str(exc)})
            else:
                ops.append({"record": text, "result": "ok", "size": json_size(evidence),
                            "json": to_json(evidence).decode() if len(text) < 1000 else None})
        kept = registry.evidence
        rows.append({"ops": ops, "evidence": [item.id for item in kept],
                     "mentions": [[mentions_device(item, mac) for mac in macs] for item in kept]})
    for size in (12, 25):
        # More than nine items, recorded out of order: E-ids sort by number, not as text.
        registry = EvidenceRegistry()
        ops = [{"reserve": "rule:dns", "result": registry.reserve("rule:dns")} for _ in range(size)]
        for number in rng.sample(range(1, size + 1), size):
            item = {"id": f"E{number}", "source": "rule:dns", "kind": "reference", "title": "Read",
                    "captured_at": "2026-12-01T10:00:00Z", "collection": "complete", "representation": "full",
                    "payload": {"blob": "a" * rng.choice([10, 1000, 3000])}}
            text = json.dumps(item)
            try:
                registry.record(Evidence.model_validate_json(text, strict=True))
            except EvidenceError as exc:
                ops.append({"record": text, "result": str(exc)})
            else:
                ops.append({"record": text, "result": "ok", "size": json_size(registry.get(item["id"])), "json": None})
        kept = registry.evidence
        rows.append({"ops": ops, "evidence": [item.id for item in kept],
                     "mentions": [[mentions_device(item, mac) for mac in macs] for item in kept]})
    for family, budget in (("monitoring", 18_000), ("rule:dns", 32_000), ("mcp:get_stats", 28_000)):
        # Items sized so the family's total lands exactly on its budget, then one byte past it.
        for overshoot in (0, 1):
            registry = EvidenceRegistry()
            ops, used = [], 0
            kind = "service_health" if family == "monitoring" else "reference"
            for index in range(1, 12):
                evidence_id = registry.reserve(family)
                ops.append({"reserve": family, "result": evidence_id})
                item = {"id": evidence_id, "source": family, "kind": kind, "title": "Read",
                        "captured_at": "2026-12-01T10:00:00Z", "collection": "complete", "representation": "full",
                        "payload": {"blob": ""}}
                empty = json_size(Evidence.model_validate(item))
                left = budget - used
                # Leave the last item room for its own envelope, so the total can land exactly.
                target = (3990 if left - 3990 >= 300 else left - 300) if left > 3990 else left + overshoot
                item["payload"]["blob"] = "a" * max(target - empty, 0)
                text = json.dumps(item)
                evidence = Evidence.model_validate_json(text, strict=True)
                try:
                    registry.record(evidence)
                except EvidenceError as exc:
                    ops.append({"record": text, "result": str(exc)})
                    break
                used += json_size(evidence)
                ops.append({"record": text, "result": "ok", "size": json_size(evidence), "json": None})
            kept = registry.evidence
            rows.append({"ops": ops, "evidence": [item.id for item in kept],
                         "mentions": [[mentions_device(item, mac) for mac in macs] for item in kept]})
    from mist_config_guardian_backend.guardian.contracts import Contract  # noqa: PLC0415

    class Noted(Contract):
        """A view whose wrapper grows once anything is counted, as the deployment item's does."""

        items: tuple[str, ...] = ()
        omitted: dict[str, int] = {}
        detail: str = ""

    def noted(kept, omitted):
        return Noted(items=kept, omitted=omitted, detail="Some items are only counted" if omitted else "")

    for index in range(400):
        # `bounded` alone, over items of uneven size, so every byte of its estimate decides what is kept.
        items = ["x" * rng.randint(0, 30) for _ in range(rng.randint(0, 9))]
        budget = rng.randint(10, 200)
        wrapped = index % 2 == 1
        try:
            view = bounded(items, budget=budget, priority=lambda item: (-len(item), item),
                           category=lambda item: "even" if len(item) % 2 == 0 else "odd",
                           build=noted if wrapped else lambda kept, omitted: Bounded[str](items=kept, omitted=omitted))
        except BudgetError:
            rows.append({"bounded_items": items, "budget": budget, "noted": wrapped, "view": None})
        else:
            rows.append({"bounded_items": items, "budget": budget, "noted": wrapped, "view": to_json(view).decode()})
    for value in mac_forms + [None, 7, "", "aabbccddeeff\n", "AABBCCDDEEFF", "aa:bb:cc:dd:ee:ff:00", "::aabbccddeeff::"]:
        rows.append({"mac_input": value, "mac": normalized_mac(value)})
    return rows



def guardian_ledger_rows(count):
    """Guardian's coverage ledger and deployment pairing for random audits, plans and device events.

    Each row builds a change set over device and non-device objects, plug-in plans that claim, exclude or miss its
    paths, and the device events around the change, then records the ledger, coverage, both views at several
    budgets, the expected devices, the anchor, the pairing and the recorded deployment conclusion.
    """
    from datetime import UTC, datetime, timedelta  # noqa: PLC0415

    from pydantic import ValidationError  # noqa: PLC0415
    from pydantic_core import to_json  # noqa: PLC0415

    from mist_config_guardian_backend.guardian import deployment as d  # noqa: PLC0415
    from mist_config_guardian_backend.guardian import ledger as lg  # noqa: PLC0415
    from mist_config_guardian_backend.guardian.change import ObjectChange, build_change_set  # noqa: PLC0415
    from mist_config_guardian_backend.guardian.contracts import (  # noqa: PLC0415
        ExpectedDevice,
        ObligationStatus,
        RulePlan,
        RunAnchor,
    )
    from mist_config_guardian_backend.guardian.evidence import BudgetError, EvidenceRegistry  # noqa: PLC0415

    rng = random.Random(20261206)
    macs = ["aabbccddee01", "aabbccddee02", "aabbccddee03", "aabbccddee04", "aabbccddee05", "aabbccddee06"]
    sites = ["s1", "s2"]
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)

    def iso(value):
        return value.isoformat().replace("+00:00", "Z")

    def json_of(value):
        return to_json(value).decode()

    def small_value():
        if rng.random() < 0.3:
            return {rng.choice(["mode", "vlan", "enabled", "servers"]): diff_scalar(rng) for _ in range(rng.randint(1, 3))}
        return diff_scalar(rng)

    def wide(position):
        """An object whose walk stops at the entry cap, so its atoms are incomplete."""
        big = {f"k{i:04d}": i for i in range(5001)}
        return ObjectChange(logical_object_id=f"lo{position}", scope="org", object_type="wlans", name="wide", version=1,
                            before={"big": big, "vlan_id": 1}, after={"big": {k: v + 1 for k, v in big.items()},
                                                                     "vlan_id": 2})

    def objects():
        items = []
        for position in range(rng.choice([0, 1, 1, 2, 2, 3])):
            device = rng.random() < 0.35
            before = {rng.choice(["vlan_id", "auth", "ssid", "port_usages", "dns", "radius"]): small_value()
                      for _ in range(rng.randint(1, 4))}
            after = {key: small_value() if rng.random() < 0.5 else value for key, value in before.items()}
            if rng.random() < 0.3:
                after[rng.choice(["notes", "vlan_id", "dns"])] = small_value()
            if after == before:
                after = {**before, "ssid": f"changed-{position}"}
            mac = rng.choice(macs[:4])
            items.append(ObjectChange(
                logical_object_id=f"lo{position}", scope="site" if device else rng.choice(["org", "site"]),
                object_type="devices" if device else rng.choice(["wlans", "networktemplates", "settings"]),
                name=rng.choice(["", f"object {position}"]), version=1, before=before, after=after,
                site_id=rng.choice(sites) if (device and rng.random() < 0.9) or rng.random() < 0.5 else None,
                device_mac=mac if device else None))
        return items

    def target():
        r = rng.random()
        if r < 0.45:
            return {"device_mac": rng.choice(macs), **({"site_id": rng.choice(sites)} if rng.random() < 0.3 else {})}
        if r < 0.85:
            return {"site_id": rng.choice(sites)}
        return {"wlan_id": "w1"} if rng.random() < 0.5 else {}

    def thorough(plugin, atoms):
        """Every atom claimed whole at both sites, so its rows can all be covered."""
        obligations = []
        for atom in atoms:
            for site in sites * rng.choice([1, 2]):
                obligations.append({"id": f"O{len(obligations) + 1}", "owner": plugin, "role": "observation",
                                    "kind": "rule", "change_ref": atom["id"], "paths": [[atom["attribute"]]],
                                    "target": {"site_id": site}})
        return {"obligations": obligations, "exclusions": []}

    def plan(plugin, atoms):
        obligations, exclusions = [], []
        for index in range(rng.randint(0, 4)):
            atom = rng.choice(atoms) if atoms and rng.random() < 0.99 else {"id": "A99", "paths": [["x"]], "attribute": "x"}
            choices = atom["paths"] + [[atom["attribute"]], ["unrelated"]]
            paths = [rng.choice(choices)[: rng.randint(1, 3)] for _ in range(rng.randint(1, 2))]
            if rng.random() < 0.25:
                exclusions.append({"owner": plugin, "change_ref": atom["id"], "paths": paths, "target": target(),
                                   "reason": "Not observable"})
                continue
            kind = rng.choice(["rule", "rule", "monitoring"])
            item = {"id": f"O{index + 1}", "owner": plugin if rng.random() < 0.99 else "other", "role": "observation",
                    "kind": kind, "change_ref": atom["id"], "paths": paths, "target": target()}
            if kind == "monitoring":
                item |= {"metric": rng.choice(["clients", "loss"]),
                         "empty_policy": rng.choice(["not_exercised", "incomplete"])}
            obligations.append(item)
        return {"obligations": obligations, "exclusions": exclusions}

    def receipt(event, mac, occurred, audit):
        timed = rng.random() > 0.12
        received = occurred + timedelta(seconds=rng.choice([0, 1, 5, 120]))
        return d.DeviceEventReceipt(receipt_id=f"r{rng.randint(1, 60):02d}", received_at=received, event_type=event,
                                    device_mac=mac, site_id=rng.choice(sites), occurred_at=occurred if timed else None,
                                    audit_id=audit)

    def receipts(audit_id, anchor_time):
        items = []
        for mac in rng.sample(macs[:4], rng.randint(0, 4)):
            family = rng.choice(["AP", "SW", "GW"])
            start = anchor_time + timedelta(seconds=rng.choice([-1900, -60, 0, 0, 1, 2]) + rng.choice([0, 0, 0.4]))
            trigger = rng.choice([f"{family}_CONFIG_CHANGED_BY_USER"] * 4 + ["AP_CONFIG_CHANGED_BY_RRM"])
            items.append(receipt(trigger, mac, start, rng.choice([audit_id] * 4 + ["audit-2", None])))
            if rng.random() < 0.2:
                other = start + timedelta(seconds=rng.choice([0, 1, 5]))
                items.append(receipt(rng.choice(["AP_CONFIG_CHANGED_BY_USER", "AP_CONFIG_CHANGED_BY_RRM"]), mac, other,
                                     rng.choice(["audit-2", None])))
            if rng.random() < 0.15:
                # The same trigger again: received twice, or without its provider time.
                again = receipt(rng.choice(["AP_CONFIG_CHANGED_BY_USER", "SW_CONFIG_CHANGED_BY_USER"]), mac,
                                start + timedelta(seconds=rng.choice([0, 1])), items[-1].audit_id)
                items.append(again.model_copy(update={"site_id": rng.choice(sites)}) if rng.random() < 0.5 else
                             items[-1].model_copy(update={"site_id": rng.choice(sites)}))
                if rng.random() < 0.4:
                    # Both known by receipt time only: the later receipt is the one shown.
                    items[-2:] = [item.model_copy(update={"occurred_at": None}) for item in items[-2:]]
            for _ in range(rng.choice([0, 1, 1, 2, 3, 5])):
                outcome = f"{family}_{rng.choice(['CONFIGURED', 'CONFIGURED', 'CONFIG_FAILED', 'CONFIG_REVERTED'])}"
                later = start + timedelta(seconds=rng.choice([-1, 0, 1, 2, 2, 30, 1799, 1800, 1801, 2400]))
                audit = rng.choice([audit_id, audit_id, None, None, "audit-2"])
                items.append(receipt(outcome, mac, later, audit))
                if rng.random() < 0.1:
                    # Another family's outcome in the same second: one paired group, two event types.
                    other = rng.choice([f for f in ("AP", "SW", "GW") if f != family])
                    items.append(receipt(f"{other}_CONFIGURED", mac, later, audit))
        for _ in range(rng.randint(0, 4)):
            event = rng.choice(["AP_CONFIG_CHANGED_BY_USER", "AP_CONFIGURED", "SW_CONFIG_FAILED", "AP_RESTARTED",
                                "XX_CONFIGURED", "AP_CONFIGURED_EXTRA", "AP_CONFIG_CHANGED_BY_RRM"])
            offset = timedelta(seconds=rng.choice([-2400, -1801, -60, 0, 1, 60, 1800, 3000]))
            items.append(receipt(event, rng.choice(macs), anchor_time + offset,
                                 rng.choice([audit_id, "audit-2", None])))
        rng.shuffle(items)
        return items

    rows = []
    for index in range(count):
        try:
            change = build_change_set(objects() + ([wide(9)] if index % 60 == 7 else []))
            if index % 60 == 7 and not change.atoms:
                continue
        except (ValueError, ValidationError, IndexError):
            continue
        atoms = [atom.model_dump(mode="json") for atom in change.atoms]
        audit_id = "audit-1"
        anchor_time = base + timedelta(microseconds=rng.choice([0, 0, 250000]))
        events = receipts(audit_id, anchor_time)
        as_of = anchor_time + timedelta(minutes=rng.choice([40, 40, 10] * 6 + [-31]))
        expected = d.expected_devices(events, audit_id=audit_id, as_of=as_of)
        devices = [item.model_dump(mode="json") for item in expected]
        if rng.random() < 0.05 and devices:
            devices.append(devices[0])
        anchor_source = rng.choice(["audit", "device_trigger", "receipt"])
        plugins = rng.sample(["dns", "wlan-auth", "switch-port"], rng.randint(0, 3))
        if rng.random() < 0.02:
            plugins.append("core")
        wide_row = index % 60 == 7
        complete = wide_row or rng.random() < 0.35
        if wide_row and not plugins:
            plugins = ["dns"]
        if complete and anchor_source == "receipt":
            anchor_source = "audit"
        plans_json = {plugin: (thorough if complete else plan)(plugin, atoms) for plugin in plugins}
        inputs = [] if complete else rng.choice([[]] * 6 + [["Version read was truncated"], ["x" * 600, "Session read failed"],
                                                           ["é" * 400], [""]])
        reported = {f"O{rng.randint(1, 16)}": rng.choice([{"status": "satisfied"}, {"status": "not_exercised"},
                                                          {"status": "unsatisfied", "reason": "No data"}])
                    for _ in range(rng.randint(0, 8))}
        row = {"change": json_of(change), "devices": devices, "plans": json.dumps(plans_json), "anchor": anchor_source,
               "inputs": inputs, "reported": reported,
               "receipts": [json_of(item) for item in events], "as_of": iso(as_of), "anchor_time": iso(anchor_time)}
        row["expected"] = json_of(expected)
        row["anchors"] = [json_of(d.resolve_anchor(events, audit_id=audit_id, audit_time=time, received_at=as_of,
                                                    as_of=as_of))
                          for time in (None, anchor_time)]
        try:
            plans = {plugin: RulePlan.model_validate(value) for plugin, value in plans_json.items()}
            ledger = lg.build_ledger(change, [ExpectedDevice.model_validate(item) for item in devices], plans,
                                     anchor_source, inputs)
        except (ValueError, ValidationError):
            row["ledger"] = None
            rows.append(row)
            continue
        if complete:
            # Report every obligation the core left open, so coverage can reach complete or not_applicable.
            exercised = rng.random() < 0.7
            reported = {item.id: {"status": "satisfied" if exercised or item.role == "precondition" else "not_exercised"}
                        for item in ledger.obligations if item.id not in ledger.statuses}
            preconditions = [item.id for item in ledger.obligations if item.role == "precondition"]
            if preconditions and rng.random() < 0.25:
                reported[rng.choice(preconditions)] = {"status": "not_exercised"}
            row["reported"] = reported
        statuses = {key: ObligationStatus.model_validate(value) for key, value in reported.items()}
        row["ledger"] = json_of(ledger)
        row["coverage"] = lg.coverage(ledger, statuses)
        budget = rng.choice([24000, 24000, 3000, 900, 300])
        row["view_budget"] = budget
        try:
            row["view"] = json_of(lg.ledger_view(ledger, statuses, budget=budget))
        except BudgetError:
            row["view"] = None
        deterministic_budget = rng.choice([6000, 6000, 700, 200])
        row["deterministic_budget"] = deterministic_budget
        try:
            row["deterministic"] = json_of(lg.deterministic_view(ledger, statuses, budget=deterministic_budget))
        except BudgetError:
            row["deterministic"] = None
        late = rng.choice([[], ["Monitoring phase failed"], ["a", "b" * 700]])
        row["late"] = late
        # The whole ledger again, so only a digest of it is kept.
        row["with_gaps"] = hashlib.sha256(to_json(ledger.with_gaps(late))).hexdigest()
        if plugins:
            plugin = rng.choice(plugins)
            local = {item["id"]: rng.choice([{"status": "satisfied"}, {"status": "unsatisfied", "reason": "r"}])
                     for item in plans_json.get(plugin, {}).get("obligations", [])[: rng.randint(0, 3)]}
            if rng.random() < 0.1:
                local["O77"] = {"status": "satisfied"}
            row["rule_plugin"] = plugin if rng.random() < 0.95 else "absent"
            row["rule_local"] = local
            try:
                row["rule_statuses"] = json_of(ledger.rule_statuses(
                    row["rule_plugin"], {k: ObligationStatus.model_validate(v) for k, v in local.items()}))
            except lg.LedgerError:
                row["rule_statuses"] = None
        probes = [target() for _ in range(3)]
        devices_of = lg.RowDevices.of(ledger)
        row["reached"] = [[probe, list(devices_of.reached_by(lg.Target.model_validate(probe)))] for probe in probes]
        frame = d.ReplayFrame(audit_id=audit_id, anchor=RunAnchor(changed_at=anchor_time, source="audit"), as_of=as_of)
        replay = d.pair_deployments(events, frame=frame, ledger=ledger)
        row["replay"] = json_of(replay)
        row["replay_statuses"] = json_of(replay.statuses)
        registry = EvidenceRegistry()
        row["conclusion"] = json_of(d.record_deployment(replay, frame=frame, registry=registry))
        row["evidence"] = [json_of(item) for item in registry.evidence]
        rows.append(row)
    return rows



def guardian_reader_rows(count):
    """Reader sessions: a discovered catalogue, MCP calls and rule reads through scripted transports, with every
    result, rejection and transport request recorded."""
    import asyncio  # noqa: PLC0415
    import copy  # noqa: PLC0415
    from datetime import UTC, datetime, timedelta  # noqa: PLC0415

    from pydantic import ValidationError  # noqa: PLC0415
    from pydantic_core import to_json  # noqa: PLC0415

    import mist_config_guardian_backend  # noqa: PLC0415
    from mist_config_guardian_backend.guardian import mcp_allowlist  # noqa: PLC0415
    from mist_config_guardian_backend.guardian.evidence import EvidenceRegistry  # noqa: PLC0415
    from mist_config_guardian_backend.guardian.reader import (  # noqa: PLC0415
        DeadlineExpiredError,
        Reader,
        ReadRejectedError,
        RuleRead,
        SiteAuthority,
        TransportError,
        evidence_windows,
    )

    fixture = Path(mist_config_guardian_backend.__file__).resolve().parents[2] / "tests" / "fixtures"
    def plain(value, names=False):
        # Prose is dropped to keep the file small; property names are kept whatever they are.
        if isinstance(value, dict):
            return {key: plain(item, key == "properties") for key, item in value.items()
                    if names or key != "description"}
        if isinstance(value, list):
            return [plain(item) for item in value]
        return value

    catalogue = [plain(tool) for tool in json.loads((fixture / "mist_mcp_catalog.json").read_text())]
    rng = random.Random(20261207)
    org = "4ac1dcf4-9d8b-7211-65c4-057819f0862b"
    other_org = "00000000-0000-0000-0000-0000000000ff"
    sites = ["978c48e6-6ef6-11e6-8bbf-02e208b2d34f", "a1b2c3d4-0000-1111-2222-333344445555"]
    other_site = "11111111-2222-3333-4444-555555555555"
    plugins = ["dns", "wlan-auth", "switch-port"]
    secret = "s3cr3t-T0KEN-value"

    class Transport:
        def __init__(self) -> None:
            self.result = None
            self.requests = []
            self.tools = None

        async def list_tools(self, *, timeout, max_bytes):
            self.requests.append(["list_tools", timeout, max_bytes])
            if isinstance(self.tools, str):
                raise TransportError(self.tools)
            return self.tools

        async def call_tool(self, name, arguments, *, timeout, max_bytes):
            self.requests.append(["call_tool", name, dict(arguments), timeout, max_bytes])
            if isinstance(self.result, str):
                raise TransportError(self.result)
            return self.result

        async def fetch(self, path, params, *, timeout, max_bytes):
            self.requests.append(["fetch", path, dict(params), timeout, max_bytes])
            if isinstance(self.result, str):
                raise TransportError(self.result)
            return self.result

    def word():
        return rng.choice(["ap", "sw", "gw", "café", "x" * rng.randint(1, 30), "line\nbreak", "tab\there", "'q'", '"dq"'])

    def scalar_value():
        return rng.choice([
            word(), rng.randint(-5, 10**6), rng.random() * 100, 1e16, 2.5e-7, True, False, None, 0, "",
            "Bearer abc.def-ghi", f"key {secret} inside", "y" * rng.choice([10, 10, 10, 1999, 2000, 2001]),
        ])

    def row():
        item = {}
        for _ in range(rng.randint(0, 5)):
            item[rng.choice(["name", "mac", "type", "count", "value", "password", "psk", "auth_keys", "note",
                             "k" * rng.choice([5, 120, 121, 130])])] = scalar_value()
        roll = rng.random()
        if roll < 0.03:
            item["org_id"] = rng.choice([org, other_org, ""])
        elif roll < 0.08:
            item["site_id"] = rng.choice([*sites, other_site, ""])
        elif roll < 0.11:
            item["$encrypted"] = "abc"
        elif roll < 0.13:
            item["nested"] = {"inner": [{"site_id": rng.choice([*sites, other_site])}]}
        return item

    def deep(level):
        value = {"leaf": 1}
        for _ in range(level):
            value = {"d": value} if rng.random() < 0.5 else [value]
        return value

    def body():
        roll = rng.random()
        if roll < 0.35:
            payload = {"results": [row() for _ in range(rng.choice([0, 1, 2, 3, 5, 10, 10, 49, 50, 51]))]}
            if rng.random() < 0.3:
                payload["total"] = rng.choice([len(payload["results"]), len(payload["results"]) + 5, "9"])
            if rng.random() < 0.15:
                payload["next_cursor"] = rng.choice(["abc", "", None])
            if rng.random() < 0.1:
                payload["has_more"] = rng.choice([True, False, 1, 0])
            if rng.random() < 0.1:
                payload["count"] = rng.choice([3, 100, "x"])
            return payload
        if roll < 0.5:
            return [row() for _ in range(rng.choice([0, 1, 5, 10, 51]))]
        if roll < 0.6:
            return {f"f{i}": scalar_value() for i in range(rng.choice([3, 99, 100, 101]))}
        if roll < 0.66:
            return deep(rng.choice([5, 11, 12, 13, 15]))
        if roll < 0.72:
            return rng.choice([scalar_value(), None])
        if roll < 0.8:
            return {"data": [row() for _ in range(rng.randint(0, 12))], "org_id": rng.choice([org, other_org])}
        if roll < 0.86:
            # One structural error flag at a time, or none that is set.
            return rng.choice([{"error": "boom"}, {"error": ""}, {"error": None, "n": 1}, {"success": False},
                               {"success": True, "n": 1}, {"success": None}, {"status": "error"},
                               {"status": "ok"}, {"status": "Error"}])
        return {"site": row(), "items": [[row(), row()], [row()]], "site_id": rng.choice([*sites, other_site])}

    def transport_failure():
        return rng.choice([
            "connection reset", f"HTTP 401 Bearer {secret}", f"token {secret} refused", "  \n spaced \t out  ",
            "", "x" * 1500,
        ])

    def tool_answer():
        roll = rng.random()
        if roll < 0.08:
            return transport_failure()
        result = body()
        if roll < 0.55:
            return {"structuredContent": result}
        if roll < 0.75:
            return {"content": [{"type": "text", "text": json.dumps(result)}]}
        if roll < 0.8:
            return {"content": [{"type": "text", "text": "not json"}, {"text": ""}, "x"]}
        if roll < 0.85:
            return {"content": [{"text": "partial"}, {"text": json.dumps(result)}], "isError": rng.choice([True, 1])}
        if roll < 0.9:
            return {"structuredContent": result, "isError": True}
        if roll < 0.94:
            return {"structuredContent": None, "content": [{"text": json.dumps(result)}]}
        return rng.choice([{}, {"content": []}, {"content": [{"text": "null"}]}, []])

    def mutated(tools):
        tools = copy.deepcopy(tools)
        for tool in tools:
            if tool["name"] not in mcp_allowlist.ALLOWLIST or rng.random() > 0.06:
                continue
            schema = tool["inputSchema"]
            roll = rng.random()
            if roll < 0.1:
                tool["annotations"] = rng.choice([None, {}, {"readOnlyHint": False}, {"readOnlyHint": 1}])
            elif roll < 0.2:
                tool["inputSchema"] = rng.choice([None, [], "schema"])
            elif roll < 0.3:
                schema["properties"]["extra"] = {"$ref": rng.choice(["https://evil.test/s", "#/$defs/x", 5])}
                schema["$defs"] = {"x": {"type": "string"}}
            elif roll < 0.4:
                schema["properties"]["broken"] = {"type": 5}
            elif roll < 0.5:
                discriminator = mcp_allowlist.ALLOWLIST[tool["name"]].discriminator
                schema["properties"].pop(discriminator, None)
            elif roll < 0.6:
                schema["properties"].pop(rng.choice(["org_id", "site_id", "start_time"]), None)
            elif roll < 0.65:
                schema["properties"]["start_time"] = {"type": "string"}
            elif roll < 0.72:
                for name in ("start_time", "end_time"):
                    if name in schema["properties"]:
                        schema["properties"][name] = {"type": rng.choice(["integer", "number"])}
            elif roll < 0.8:
                schema["additionalProperties"] = False
            elif roll < 0.88:
                if "limit" in schema["properties"]:
                    schema["properties"]["limit"] = {"type": "integer", "minimum": 1, "maximum": 100}
            elif roll < 0.92:
                schema["properties"]["tags"] = {"type": "array", "items": {"type": "string"}}
            elif roll < 0.96:
                schema["properties"]["weird"] = rng.choice(["notaschema", 3])
            else:
                schema["properties"]["named"] = {"type": "string", "pattern": "^[a-z]+$"}
        if rng.random() < 0.05:
            tools.append(copy.deepcopy(tools[1]))
            tools[-1]["annotations"] = {}
        rng.shuffle(tools)
        return tools

    def window_args(windows, time_kind):
        names = ["before", "after", "combined"]
        start, end = (int(getattr(windows, rng.choice(names)).start.timestamp()),
                      int(getattr(windows, rng.choice(names)).end.timestamp()))
        roll = rng.random()
        if roll < 0.5:
            name = rng.choice(names)
            window = getattr(windows, name)
            start, end = int(window.start.timestamp()), int(window.end.timestamp())
        form = rng.random()
        if form < 0.3:
            return {"start_time": str(start), "end_time": str(end)}
        if form < 0.5:
            return {"start_time": start, "end_time": end}
        if form < 0.6:
            return {"start_time": float(start), "end_time": f" {end} "}
        if form < 0.7:
            return {"start_time": start + rng.choice([1, -1]), "end_time": end}
        if form < 0.78:
            return {"start_time": rng.choice(["abc", "1e9", "+5", None, True, [start]]), "end_time": end}
        if form < 0.85:
            return {"end_time": end}
        return {} if time_kind else {"start_time": start, "end_time": end}

    def nested_filter():
        roll = rng.random()
        if roll < 0.2:
            return {"type": "AP_RESTARTED"}
        if roll < 0.3:
            return {"org_id": rng.choice([org, other_org, [org, other_org], [org]])}
        if roll < 0.4:
            return {"site_id": rng.choice([*sites, other_site, [sites[0], other_site], ""])}
        if roll < 0.5:
            return {"scope": rng.choice(["org", "site", "", None, 5]),
                    "scope_id": rng.choice([org, other_org, sites[0], other_site, [org, other_org]])}
        if roll < 0.6:
            return {rng.choice(["start", "end", "duration", "start_time"]): 5}
        if roll < 0.7:
            return {"api_token": "x"}
        if roll < 0.8:
            return {"list": [{"site_id": rng.choice([sites[0], other_site])}]}
        if roll < 0.9:
            return deep(rng.choice([10, 11, 12, 13]))
        return {"deep": {"org_id": other_org}}

    def call_args(windows, tool):
        entry = mcp_allowlist.ALLOWLIST.get(tool)
        arguments = {}
        if entry is not None and rng.random() < 0.95:
            values = list(entry.kinds)
            arguments[entry.discriminator] = (rng.choice(["psks", "nonsense", 5]) if rng.random() < 0.08
                                              else rng.choice(values))
        roll = rng.random()
        if roll < 0.72:
            arguments["site_id"] = rng.choice([*sites, sites[0], other_site])
        elif roll < 0.77:
            arguments["site_id"] = rng.choice([None, 5])
        roll = rng.random()
        if roll < 0.12:
            arguments["org_id"] = org
        elif roll < 0.2:
            arguments["org_id"] = rng.choice([other_org, None, 5])
        if entry is not None and (entry.time_ranged or rng.random() < 0.1):
            arguments |= window_args(windows, entry.time_ranged)
        for _ in range(rng.choice([0, 0, 0, 1, 2])):
            name = rng.choice(["limit", "limit", "filters", "params", "duration", "page", "next_cursor",
                               "password", "unknown_arg", "object_id", "count_only", "tags", "named"])
            arguments[name] = {
                "limit": rng.choice([5, 10, 50, "7", 3.0, True, "abc", 0, 1000]),
                "filters": nested_filter(),
                "params": nested_filter(),
                "count_only": rng.choice([True, "yes"]),
                "tags": rng.choice([["a", "b"], ["a", 5], "a"]),
                "named": rng.choice(["abc", "ABC"]),
                "object_id": rng.choice(["x", 5]),
            }.get(name, "x")
        if entry is not None and entry.time_ranged and rng.random() < 0.3:
            # The free-form filter object a time-ranged tool advertises, scoped like a top-level argument.
            arguments["params" if tool == "get_mist_insights" else "filters"] = nested_filter()
        if rng.random() < 0.3:
            items = list(arguments.items())
            rng.shuffle(items)
            arguments = dict(items)
        return arguments

    def rule_request():
        plugin = rng.choice(plugins)
        site = rng.choice([*sites, *sites, other_site])
        path = rng.choice([
            f"/api/v1/sites/{site}/stats/devices", f"/api/v1/sites/{site}/stats/devices",
            f"/api/v1/sites/{sites[0]}/stats/devices", f"/api/v1/sites/{sites[1]}/devices",
            f"/api/v1/orgs/{org}/sites", f"/api/v1/orgs/{org}/stats", f"/api/v1/orgs/{other_org}/x",
            "/api/v1/const/countries", "/api/v1/const/device_models", "/api/v1/self",
            f"/api/v1/orgs/{org}/sites/{site}/wlans",
        ])
        request = {"plugin": plugin, "title": "DNS servers", "kind": rng.choice(
            ["service_health", "configuration", "reference"]), "path": path}
        if rng.random() < 0.4:
            request["params"] = rng.choice([
                {"limit": rng.choice(["10", "5", " 7 ", "1_0", "x", "-3"])}, {"org_id": rng.choice([org, other_org])},
                {"site_id": rng.choice([sites[0], other_site])}, {"start": "1"}, {"duration": "1h"},
                {"api_key": "x"}, {"type": "ap"}, {"type": "ap", "limit": "2"},
            ])
        if rng.random() < 0.5:
            request["site_id"] = rng.choice([*sites, *sites, other_site])
        if rng.random() < 0.3:
            request["device_macs"] = rng.choice([["aabbccddeeff"], ["aabbccddeeff", "001122334455"]])
        if rng.random() < 0.5:
            request["window"] = rng.choice(["before", "after", "combined"])
        if rng.random() < 0.3:
            request["omit_fields"] = rng.choice([["mac"], ["name", "value"], ["mac"], ["password", "name"]])
        if rng.random() < 0.15:
            request["org_neutral"] = rng.choice([True, False])
        if rng.random() < 0.22:
            # One invalid or edge field at a time, so that valid requests stay common.
            field, value = rng.choice([
                ("plugin", "unknown"), ("plugin", "Bad_Plugin"), ("plugin", "dns"),
                ("title", ""), ("title", "t" * 501), ("title", "t" * 500), ("kind", "deployment"),
                ("path", f"/api/v1/sites/{sites[0]}/../x"), ("path", f"/api/v1/sites/{sites[0]}//x"),
                ("path", "relative/path"), ("path", "/api/v1/sites/" + "a" * 300),
                ("params", {"limit": 5}), ("site_id", ""), ("device_macs", ["AABBCCDDEEFF"]), ("device_macs", []),
                ("window", "later"), ("omit_fields", ["x"] * 9), ("omit_fields", ["mac", ""]),
                ("extra", "x"), ("org_neutral", 5),
            ])
            request[field] = value
        return request

    def dumped(evidence):
        return to_json(evidence).decode()

    async def session():
        changed_at = datetime(2026, 9, 16, 4, 41, 35, rng.choice([0, 0, 999999, 500000]), tzinfo=UTC)
        as_of = changed_at + timedelta(minutes=rng.choice([0, 5, 30, 60, 90]), microseconds=rng.choice([0, 1]))
        windows = evidence_windows(changed_at, as_of)
        authority = {"site_ids": sorted(rng.choice([sites, sites, [sites[0]], [sites[0]], [sites[1]], []])),
                     "org_wide": rng.random() < 0.3}
        deadlines = {"rule": rng.choice([50.0, 100.0, 1000.0]), "agent": rng.choice([60.0, 200.0, 1000.0])}
        allowances = {plugin: rng.randint(0, 3) for plugin in plugins if rng.random() < 0.9}
        secrets = rng.choice([[], [secret], [secret, ""]])
        mcp = Transport() if rng.random() < 0.95 else None
        rules = Transport() if rng.random() < 0.92 else None
        if mcp is not None:
            roll = rng.random()
            mcp.tools = (
                {"tools": mutated(catalogue)} if roll < 0.93
                else rng.choice([{"tools": "x"}, {}, transport_failure(), {"tools": [5, {"name": 3}]}])
            )
        now = [0.0]
        reader = Reader(
            org_id=org,
            authority=SiteAuthority(site_ids=frozenset(authority["site_ids"]), org_wide=authority["org_wide"]),
            windows=windows,
            registry=EvidenceRegistry(),
            deadlines=deadlines,
            rule_allowances=allowances,
            mcp_transport=mcp,
            rule_transport=rules,
            clock=lambda: now[0],
            secrets=secrets,
        )
        steps = []
        made = []
        discover_first = rng.random() < 0.85
        for index in range(rng.randint(3, 14)):
            now[0] = round(now[0] + rng.choice([0.0, 0.5, 3.25, 10.0, 40.0]), 2)
            # An attempt usually discovers its tools first; a call before discovery is refused.
            roll = 0.99 if index == 0 and discover_first else rng.random()
            step = {"clock": now[0]}
            transport = None
            try:
                if roll < 0.55:
                    tool = (rng.choice(["get_mist_self", "find_mist_entity"]) if rng.random() < 0.08
                            else rng.choice([*mcp_allowlist.ALLOWLIST, "get_mist_stats", "search_mist_data"]))
                    arguments = call_args(windows, tool)
                    if made and rng.random() < 0.15:
                        tool, arguments = copy.deepcopy(rng.choice(made))
                    made.append((tool, copy.deepcopy(arguments)))
                    step |= {"op": "call", "tool": tool, "arguments": arguments, "answer": tool_answer()}
                    transport = mcp
                    if mcp is not None:
                        mcp.result = step["answer"]
                    before = len(mcp.requests) if mcp else 0
                    evidence = await reader.call(tool, arguments)
                    step["evidence"] = dumped(evidence)
                elif roll < 0.88:
                    request = rule_request()
                    step |= {"op": "read", "request": request, "answer": body() if rng.random() > 0.1
                             else transport_failure()}
                    transport = rules
                    try:
                        parsed = RuleRead.model_validate_json(json.dumps(request))
                    except ValidationError:
                        step["invalid"] = True
                        steps.append(step)
                        continue
                    if rules is not None:
                        rules.result = step["answer"]
                    before = len(rules.requests) if rules else 0
                    evidence = await reader.read(parsed)
                    step["evidence"] = dumped(evidence)
                    step["full_result"] = reader.full_result(evidence)
                elif roll < 0.94:
                    names = rng.sample([*mcp_allowlist.ALLOWLIST, "unknown"], rng.randint(1, 3))
                    step |= {"op": "drop", "names": names, "reason": rng.choice(["over budget", "not needed"])}
                    dropped = reader.drop_tools(names, step["reason"])
                    step["catalogue"] = {"tools": list(dropped.tools), "rejected": dict(dropped.rejected)}
                else:
                    step["op"] = "tools"
                    transport = mcp
                    before = len(mcp.requests) if mcp else 0
                    found = await reader.tools()
                    step["catalogue"] = {
                        "tools": {name: spec.prompt_schema for name, spec in found.tools.items()},
                        "rejected": dict(found.rejected),
                    }
            except ReadRejectedError as exc:
                step["rejected"] = [exc.category, exc.detail]
            except DeadlineExpiredError as exc:
                step["deadline"] = str(exc)
            if transport is not None and step["op"] != "drop":
                step["requests"] = transport.requests[before:]
            if not step.get("requests") or step["op"] == "tools":
                step.pop("answer", None)
            steps.append(step)
        return {
            "org": org,
            "authority": authority,
            "changed_at": changed_at.isoformat().replace("+00:00", "Z"),
            "as_of": as_of.isoformat().replace("+00:00", "Z"),
            "deadlines": deadlines,
            "allowances": allowances,
            "secrets": secrets,
            "mcp": None if mcp is None else mcp.tools,
            "rules": rules is not None,
            "steps": steps,
            "budget": reader.budget.model_dump(),
            "catalogue_calls": reader.catalogue_calls,
        }

    rows = []
    while len(rows) < count:
        # The session keeps its key order (arguments, schemas and results are read in order), so it is one string.
        rows.append({"session": json.dumps(asyncio.run(session()), ensure_ascii=False)})
    return rows


def guardian_agent_rows(count):
    """Agent runs: a seeded evidence registry, a change view, a deterministic conclusion and plug-in hints, with a
    scripted model and a scripted MCP transport answering every turn, and every step, request and conclusion
    recorded."""
    import asyncio  # noqa: PLC0415
    import os  # noqa: PLC0415
    from datetime import UTC, datetime, timedelta  # noqa: PLC0415

    from pydantic_core import to_json  # noqa: PLC0415

    import mist_config_guardian_backend  # noqa: PLC0415
    from mist_config_guardian_backend.guardian import agent, mcp_allowlist  # noqa: PLC0415
    from mist_config_guardian_backend.guardian.change import AtomView  # noqa: PLC0415
    from mist_config_guardian_backend.guardian.contracts import Evidence  # noqa: PLC0415
    from mist_config_guardian_backend.guardian.evidence import (  # noqa: PLC0415
        Bounded,
        EvidenceError,
        EvidenceRegistry,
        json_size,
    )
    from mist_config_guardian_backend.guardian.ledger import DeterministicView, ObligationView  # noqa: PLC0415
    from mist_config_guardian_backend.guardian.reader import (  # noqa: PLC0415
        Reader,
        SiteAuthority,
        TransportError,
        evidence_windows,
    )

    fixture = Path(mist_config_guardian_backend.__file__).resolve().parents[2] / "tests" / "fixtures"

    def plain(value, names=False):
        if isinstance(value, dict):
            return {key: plain(item, key == "properties") for key, item in value.items()
                    if names or key != "description"}
        if isinstance(value, list):
            return [plain(item) for item in value]
        return value

    catalogue = [plain(tool) for tool in json.loads((fixture / "mist_mcp_catalog.json").read_text())]
    debug = bool(os.environ.get("GUARDIAN_AGENT_PROMPTS"))
    rng = random.Random(20261208)
    org = "4ac1dcf4-9d8b-7211-65c4-057819f0862b"
    sites = ["978c48e6-6ef6-11e6-8bbf-02e208b2d34f", "a1b2c3d4-0000-1111-2222-333344445555"]
    other_site = "11111111-2222-3333-4444-555555555555"
    secret = "s3cr3t-T0KEN-value"
    macs = ["aabbccddeeff", "001122334455", "5c5b35000001", "d420b0123456", "f01c2d3e4f50"]
    plugins = ["dns", "wlan-auth", "wlan-removal", "switch-port"]

    def written_mac(mac):
        return rng.choice([
            mac, mac.upper(), ":".join(mac[i:i + 2] for i in range(0, 12, 2)),
            "-".join(mac[i:i + 2] for i in range(0, 12, 2)).upper(), ".".join(mac[i:i + 4] for i in range(0, 12, 4)),
        ])

    def text(limit=60):
        return rng.choice([
            "AP lost its uplink", "clients failed to authenticate", "café wlan", "line\nbreak", "tab\there",
            f"key {secret} inside", "Bearer abc.def-ghi", "  padded  ", "x" * rng.randint(1, limit), "é" * 300,
            "日本語のテキスト", "'q' \"dq\"",
        ])

    class Transport:
        def __init__(self, tools):
            self.tools = tools
            self.answers = []
            self.requests = []

        async def list_tools(self, *, timeout, max_bytes):
            self.requests.append(["list_tools", timeout, max_bytes])
            if isinstance(self.tools, str):
                raise TransportError(self.tools)
            return self.tools

        async def call_tool(self, name, arguments, *, timeout, max_bytes):
            self.requests.append(["call_tool", name, dict(arguments), timeout, max_bytes])
            answer = tool_answer()
            self.answers.append(answer)
            if isinstance(answer, str):
                raise TransportError(answer)
            return answer

    def rows_naming(count, wide=False):
        items = []
        for _ in range(count):
            item = {"mac": written_mac(rng.choice(macs))} if rng.random() < 0.7 else {}
            item["name"] = text(30)
            if rng.random() < 0.3:
                item["site_id"] = rng.choice(sites)
            if wide:
                item["note"] = "n" * rng.randint(100, 300)
            if rng.random() < 0.1:
                item["password"] = secret
            items.append(item)
        return items

    def tool_answer():
        roll = rng.random()
        if roll < 0.1:
            return rng.choice(["connection reset", f"HTTP 401 Bearer {secret}", "", "x" * 1200])
        result = {"results": rows_naming(rng.choice([0, 1, 3, 10, 30]), wide=rng.random() < 0.4)}
        if roll < 0.7:
            return {"structuredContent": result}
        if roll < 0.9:
            return {"content": [{"type": "text", "text": json.dumps(result)}]}
        return {"structuredContent": result, "isError": True}

    def evidence_seed(registry, windows, source, kind, target, collection="complete"):
        identity = registry.reserve(source)
        payload = {}
        if collection != "error":
            payload = rng.choice([
                {"results": rows_naming(rng.randint(0, 4))},
                {"summary": {"failed": rng.randint(0, 9), "mac": written_mac(rng.choice(macs))}},
                {"rows": [[written_mac(rng.choice(macs))]]},
                {},
            ])
        seed = {
            "source": source,
            "kind": kind,
            "title": rng.choice(["Monitoring results", "Deployment pairing", "WLAN sessions"] * 3 + ["t" * 500]),
            "captured_at": windows.as_of,
            "window": rng.choice([None, windows.before, windows.after, windows.combined]),
            "scope": {"site_ids": rng.sample(sites, rng.randint(0, 2)),
                      "device_macs": sorted(rng.sample(macs, rng.choice([0, 0, 1, 2])))},
            "collection": collection,
            "representation": rng.choice(["full", "digest"]),
            "payload": payload,
            "detail": rng.choice(["The read failed: boom", f"failed {secret}"]) if collection == "error"
            else rng.choice(["", "", "12 rows"]),
        }
        evidence = Evidence(id=identity, **seed)
        pad = 0
        if target:
            pad = max(target - json_size(evidence) - (9 if payload else 8), 0)
            if pad:
                evidence = Evidence(id=identity, **{**seed, "payload": {**payload, "pad": "p" * pad}})
        try:
            registry.record(evidence)
            recorded = True
        except EvidenceError:
            recorded = False
        dumped = json.loads(to_json(evidence))
        dumped.pop("id")
        dumped["payload"].pop("pad", None)
        return {"evidence": dumped, "pad": pad, "recorded": recorded}

    def seeds(registry, windows, heavy):
        made = []
        for _ in range(rng.choice([0, 1, 2, 3]) if not heavy else 4):
            made.append(evidence_seed(registry, windows, "monitoring", "service_health",
                                      4_400 if heavy else rng.choice([0, 0, 2_000])))
        if rng.random() < (1 if heavy else 0.6):
            made.append(evidence_seed(registry, windows, "deployment", "deployment",
                                      3_900 if heavy else rng.choice([0, 4_100])))
        for _ in range(8 if heavy else rng.choice([0, 1, 2, 4])):
            made.append(evidence_seed(
                registry, windows, f"rule:{rng.choice(plugins)}",
                rng.choice(["service_health", "service_health", "configuration", "reference"]),
                rng.choice([3_900, 3_990]) if heavy else rng.choice([0, 0, 1_000, 4_100]),
                collection=rng.choice(["complete", "complete", "partial", "error"]),
            ))
        for _ in range(rng.choice([4, 6, 7]) if heavy else rng.choice([0, 0, 1])):
            made.append(evidence_seed(
                registry, windows, f"mcp:{rng.choice(['search_mist_data', 'get_mist_stats', 'get_mist_config'])}",
                rng.choice(["service_health", "configuration"]),
                rng.choice([3_900, 3_990]) if heavy else rng.choice([0, 1_000]),
                collection=rng.choice(["complete", "partial", "error"]),
            ))
        return made

    def change_view(heavy):
        atoms = []
        for index in range(rng.choice([1, 2, 3, 4]) if not heavy else 6):
            atoms.append(AtomView.model_validate({
                "id": f"A{index + 1}",
                "object_type": rng.choice(["wlans", "sites", "devices", "networktemplates"]),
                "name": rng.choice(["", "corp", "café", "n" * 128]),
                "site_id": rng.choice([None, *sites]),
                "device_mac": rng.choice([None, None, *macs]),
                "attribute": rng.choice(["auth", "enabled", "port_config", "dns_servers"]),
                "path_count": rng.randint(1, 9),
                "paths_complete": rng.random() < 0.8,
                "changes": [
                    {"path": rng.choice(["auth.type", "port_config.ge-0/0/1.poe_disabled", "p" * 200]),
                     "kind": rng.choice(["added", "modified", "removed"]),
                     "before": rng.choice([None, "psk", "v" * (280 if heavy else 20)]),
                     "after": rng.choice([None, "eap", "w" * (280 if heavy else 20)])}
                    for _ in range(rng.randint(0, 3) if not heavy else 3)
                ],
            }))
        omitted = {"atom": rng.randint(1, 30)} if rng.random() < 0.2 else {}
        return Bounded[AtomView](items=tuple(atoms), omitted=omitted)

    def deterministic(heavy):
        views = []
        for index in range(rng.choice([0, 1, 2, 5]) if not heavy else 14):
            views.append(ObligationView.model_validate({
                "id": f"O{index + 1}",
                "owner": rng.choice(["core", *plugins]),
                "kind": rng.choice(["monitoring", "rule", "deployment"]),
                "role": rng.choice(["precondition", "observation"]),
                "change_ref": rng.choice([None, "A1", "A2"]),
                "target": rng.choice([{}, {"site_id": sites[0]}, {"device_mac": macs[0], "site_id": sites[1]},
                                      {"site_id": sites[0], "port_id": "ge-0/0/1", "device_mac": macs[1]}]),
                "metric": rng.choice([None, "ap-health", "successful-connect"]),
                "status": rng.choice(["unsatisfied", "not_exercised"]),
                "reason": rng.choice([None, "The read failed.", "r" * 300]),
                "evidence_ids": rng.choice([[], ["E1"], ["E2", "E3"]]),
            }))
        omitted = {"obligation": rng.randint(1, 9)} if rng.random() < 0.2 else {}
        return DeterministicView(
            coverage=rng.choice(["complete", "complete", "partial", "insufficient", "not_applicable"]),
            unsatisfied=Bounded[ObligationView](items=tuple(views), omitted=omitted),
        )

    def hints(heavy):
        names = ["impact-rules-wlan", "impact-rules-port", "dns", "switch-port", "impact-rules-" + "x" * 130,
                 "wlan-auth", "a-first"]
        chosen = rng.sample(names, rng.choice([0, 0, 1, 2, 4]) if not heavy else 6)
        return {name: rng.choice(["Check the RADIUS reachability.", "h" * 600, "multi\nline hint", "",
                                  f"secret {secret}"]) for name in chosen}

    def window_args(windows):
        name = rng.choice(["before", "after", "combined"])
        window = getattr(windows, name)
        start, end = int(window.start.timestamp()), int(window.end.timestamp())
        if rng.random() < 0.15:
            start += 1
        return {"start_time": start, "end_time": end}

    def call_action(windows):
        tool = rng.choice([*mcp_allowlist.ALLOWLIST, *mcp_allowlist.ALLOWLIST, "get_mist_self", "made_up"])
        entry = mcp_allowlist.ALLOWLIST.get(tool)
        arguments = {}
        if entry is not None:
            arguments[entry.discriminator] = (rng.choice(list(entry.kinds)) if rng.random() < 0.92
                                              else "nonsense")
            if entry.site_scopable and rng.random() < 0.8:
                arguments["site_id"] = rng.choice([*sites, sites[0], other_site])
            if entry.time_ranged and rng.random() < 0.9:
                arguments |= window_args(windows)
        roll = rng.random()
        if roll < 0.08:
            arguments["password"] = secret
        elif roll < 0.14:
            arguments["filters"] = {"note": f"Bearer {secret}"}
        elif roll < 0.2:
            arguments["filters"] = {"blob": "b" * rng.choice([500, 1200, 3000])}
        elif roll < 0.24:
            arguments |= {f"k{index}": index for index in range(30)} | {"blob": "z" * 900}
        action = {"action": "call", "tool": tool, "arguments": arguments}
        if rng.random() < 0.6:
            action["purpose"] = rng.choice(["Compare client sessions.", "p" * 500])
        return action

    def report_action(user, coverage, registry):
        visible = [line.split('"', 4)[3] for line in user.split("\n") if line.startswith('{"id":"E')]
        withheld = [line.split(":", 1)[0] for line in user.split("\n") if line.endswith(": withheld (not citable)")]
        citable = [identity for identity in visible if registry.get(identity).collection != "error"]
        health = [identity for identity in citable if registry.get(identity).kind == "service_health"]
        careful = rng.random() < 0.65

        def cite(limit=3):
            pool = citable if careful else [*visible, *withheld, "E999", "E1", *citable]
            chosen = rng.sample(pool, min(len(pool), rng.randint(0, limit))) if pool else []
            if careful and health and rng.random() < 0.8:
                chosen.append(rng.choice(health))
            return chosen

        bands = ["none", "info", "warning", "critical"]
        peak = rng.choice(bands)
        if careful and peak == "none" and coverage != "complete" and rng.random() < 0.8:
            peak = rng.choice(bands[1:])
        current = rng.choice(bands[: bands.index(peak) + 1]) if careful else rng.choice(bands)
        action = {
            "action": "report",
            "peak_impact": peak,
            "current_impact": current,
            "confidence": rng.choice(["low", "medium"]),
            "summary": rng.choice(["Clients lost service after the change."] * 3 + [text(500), "s" * 2000, ""]),
            "evidence": cite(),
        }
        if rng.random() < 0.6:
            many = rng.random() < 0.15
            action["findings"] = [
                {"text": "f" * 500 if many else text(), "impact": rng.choice(bands[: bands.index(peak) + 1]),
                 "evidence": cite(2) if careful or rng.random() < 0.7 else []}
                for _ in range(20 if many else rng.randint(0, 4))
            ]
            for finding in action["findings"]:
                if not finding["evidence"] and rng.random() < 0.7:
                    finding.pop("evidence")
        if rng.random() < 0.4:
            devices = []
            for _ in range(rng.randint(1, 3)):
                cited = cite(2)
                named = [mac for identity in cited if registry.get(identity) is not None
                         for mac in macs if mac in to_json(registry.get(identity)).decode().replace(":", "")
                         .replace("-", "").replace(".", "").lower()]
                mac = rng.choice(named) if named and careful else rng.choice([*macs, "not-a-mac", "AABBCCDDEEFF"])
                devices.append({"mac": written_mac(mac) if len(mac) == 12 else mac,
                                "impact": rng.choice(bands[: bands.index(peak) + 1]) if careful
                                else rng.choice(bands), "evidence": cited})
            action["impacted_devices"] = devices
        if rng.random() < 0.5:
            many = rng.random() < 0.15
            action["gaps"] = [("g" * 500 if many else text()) for _ in range(20 if many else rng.randint(0, 3))]
        return action

    def malformed():
        return rng.choice([
            {"action": "call", "tool": "x"},
            {"action": "report", "peak_impact": "severe", "current_impact": "none", "confidence": "low",
             "summary": "", "evidence": []},
            {"action": "report", "peak_impact": "none", "current_impact": "none", "confidence": "low",
             "summary": "s", "evidence": ["e1"]},
            {"action": "call", "tool": "search_mist_data", "arguments": [], "purpose": "x"},
            {"action": "dance"},
            {"action": "report", "peak_impact": "info", "current_impact": "info", "confidence": "low",
             "summary": "s", "evidence": [], "findings": [{"text": "", "impact": "info"}]},
            [1, 2],
            "report",
        ])

    async def session():
        heavy = rng.random() < 0.15
        changed_at = datetime(2026, 9, 16, 4, 41, 35, rng.choice([0, 500000]), tzinfo=UTC)
        as_of = changed_at + timedelta(minutes=rng.choice([5, 30, 60, 90]))
        windows = evidence_windows(changed_at, as_of)
        registry = EvidenceRegistry()
        seeded = seeds(registry, windows, heavy)
        inputs = agent.AgentInputs(change=change_view(heavy), deterministic=deterministic(heavy), hints=hints(heavy))
        authority = {"site_ids": sorted(rng.choice([sites, sites, sites, [sites[0]], []])),
                     "org_wide": rng.random() < 0.3}
        deadlines = {"rule": 100.0, "agent": rng.choice([200.0, 200.0, 200.0, 12.0])}
        reader_now = rng.choice([0.0, 0.0, 10.0])
        secrets = rng.choice([[], [secret]])
        roll = rng.random()
        if roll < 0.65:
            tools = {"tools": list(catalogue)}
        elif roll < 0.92:
            tools = {"tools": rng.sample(catalogue, rng.randint(3, len(catalogue)))}
        else:
            tools = rng.choice(["connection refused", {"tools": []}])
        transport = Transport(tools) if rng.random() < 0.96 else None
        times = []
        now = [0.0]
        reader = Reader(
            org_id=org,
            authority=SiteAuthority(site_ids=frozenset(authority["site_ids"]), org_wide=authority["org_wide"]),
            windows=windows,
            registry=registry,
            deadlines=deadlines,
            rule_allowances={},
            mcp_transport=transport,
            rule_transport=None,
            # The Reader reads the agent's clock without advancing it, so a call can outlive the agent deadline.
            clock=lambda: now[0] + reader_now,
            secrets=secrets,
        )
        deadline = rng.choice([60.0] * 14 + [5.0, 0.0])

        def clock():
            now[0] = round(now[0] + rng.choice([0.0, 0.25, 1.5, 3.0, 4.125]), 3)
            times.append(now[0])
            return now[0]

        answers = []
        prompts = []
        style = rng.choice(["caller", "careful"] if heavy else ["caller", "reporter", "chaotic", "careful"])

        class Model:
            async def complete(self, system, user):
                prompts.append(user)
                roll = rng.random()
                if roll < 0.04:
                    message = rng.choice(["rate limited", f"HTTP 500 Bearer {secret}", "e" * 1500, " multi\nline "])
                    answers.append({"error": message})
                    raise agent.ModelError(message)
                roll = rng.random()
                calls = {"caller": 0.75, "reporter": 0.15, "chaotic": 0.35, "careful": 0.45}[style]
                if roll < 0.06 and style != "careful":
                    output = rng.choice(["not json", "", "```json\n{}\n```", '{"action":"call"', "  ", "{} {}"])
                elif roll < 0.14 and style != "careful":
                    output = json.dumps(malformed())
                elif roll < 0.14 + calls:
                    output = json.dumps(call_action(windows), ensure_ascii=rng.random() < 0.5)
                else:
                    action = report_action(user, inputs.deterministic.coverage, registry)
                    output = json.dumps(action, ensure_ascii=rng.random() < 0.5,
                                        indent=2 if rng.random() < 0.1 else None)
                answers.append({"output": output})
                return output

        client = Model() if rng.random() < 0.97 else None
        catalogue_budget = rng.choice([agent.TOOL_CATALOGUE_BUDGET] * 7 + [3_000, 1_200, 200])
        run = await agent.run_agent(
            client=client,
            reader=reader,
            registry=registry,
            inputs=inputs,
            deadline=deadline,
            clock=clock,
            secrets=secrets,
            catalogue_budget=catalogue_budget,
        )
        return {
            "org": org,
            "authority": authority,
            "changed_at": changed_at.isoformat().replace("+00:00", "Z"),
            "as_of": as_of.isoformat().replace("+00:00", "Z"),
            "deadlines": deadlines,
            "reader_now": reader_now,
            "secrets": secrets,
            "seeds": seeded,
            "inputs": {"change": inputs.change.model_dump(mode="json"),
                       "deterministic": inputs.deterministic.model_dump(mode="json"),
                       "hints": inputs.hints},
            # The catalogue is written once, in the file's first row; a session names the tools it discovers.
            "tools": None if transport is None else (
                {"names": [tool["name"] for tool in tools["tools"]]} if isinstance(tools, dict) else tools),
            "answers": [] if transport is None else transport.answers,
            "model": None if client is None else answers,
            "clock": times,
            "deadline": deadline,
            "catalogue_budget": catalogue_budget,
            "steps": [step.model_dump(mode="json") for step in run.steps],
            "conclusion": run.conclusion.model_dump(mode="json"),
            "turns": run.turns,
            "requests": [] if transport is None else transport.requests,
            "budget": reader.budget.model_dump(),
            # What the run itself recorded; the seeded evidence is in the seeds.
            "evidence": [json.loads(to_json(item)) for item in registry.evidence if int(item.id[1:]) > len(seeded)],
            **({"prompts": prompts} if debug else {}),
        }

    rows = [{"catalogue": json.dumps(catalogue)}]
    while len(rows) < count + 1:
        rows.append({"session": json.dumps(asyncio.run(session()), ensure_ascii=False)})
    return rows


def guardian_composition_rows(count):
    """Verdict compositions: random conclusions from every source, agent reports, evidence and per-device rows,
    with the verdict Python composes from them."""
    from pydantic import ValidationError  # noqa: PLC0415

    from mist_config_guardian_backend.guardian.composition import DeviceSeverity, compose  # noqa: PLC0415
    from mist_config_guardian_backend.guardian.contracts import (  # noqa: PLC0415
        AgentConclusion,
        Conclusion,
        Evidence,
    )

    rng = random.Random(20261209)
    bands = ["none", "info", "warning", "critical"]
    sites = ["978c48e6-6ef6-11e6-8bbf-02e208b2d34f", "a1b2c3d4-0000-1111-2222-333344445555"]

    def macs(count):
        return [f"{index:012x}" for index in rng.sample(range(1, 400), count)]

    def ordered():
        peak = rng.choices(bands, weights=[5, 3, 2, 1])[0]
        return peak, rng.choice(bands[: bands.index(peak) + 1])

    def gap_texts():
        pool = ["No outage evaluation covers the site", "read failed", "café gap", "shared gap"] * 3 + ["g" * 500]
        return [rng.choice(pool) if rng.random() < 0.7 else f"gap {rng.randint(1, 60)}"
                for _ in range(rng.choice([0, 0, 1, 2, 5, 12]))]

    def impacts(pool, peak, ids):
        return [{"mac": rng.choice(pool), "severity": rng.choice(bands[: bands.index(peak) + 1]),
                 "evidence_ids": rng.sample(ids, rng.randint(0, min(2, len(ids))))}
                for _ in range(rng.choice([0, 0, 1, 3, 8]))]

    def conclusion(pool, ids):
        peak, current = ordered()
        return Conclusion.model_validate({
            "peak": peak, "current": current,
            "findings": [{"text": "finding", "severity": rng.choice(bands), "evidence_ids": []}
                         for _ in range(rng.randint(0, 2))],
            "impacted_devices": impacts(pool, peak, ids),
            "gaps": gap_texts(),
        })

    def agent(pool, ids):
        if rng.random() < 0.3:
            return AgentConclusion(concluded=False, reason=rng.choice(["The provider failed: boom", "r" * 300]),
                                   gaps=gap_texts())
        peak, current = ordered()
        return AgentConclusion.model_validate({
            "concluded": True, "peak": peak, "current": current, "confidence": rng.choice(["low", "medium"]),
            "summary": "s", "evidence_ids": rng.sample(ids, rng.randint(0, min(2, len(ids)))),
            "findings": [{"text": "f", "severity": rng.choice(bands),
                          "evidence_ids": rng.sample(ids, rng.randint(0, min(1, len(ids))))}
                         for _ in range(rng.randint(0, 2))],
            "impacted_devices": impacts(pool, peak, ids),
            "gaps": gap_texts(),
        })

    def evidence(count):
        items = []
        for index in range(1, count + 1):
            collection = rng.choice(["complete", "partial", "error"])
            source = rng.choice(["monitoring", "deployment", "rule:dns", "mcp:search_mist_data"])
            kind = ("service_health" if source == "monitoring" else "deployment" if source == "deployment"
                    else rng.choice(["service_health", "configuration", "reference"]))
            items.append(Evidence.model_validate({
                "id": f"E{index}", "source": source, "kind": kind, "title": "t",
                "captured_at": "2026-09-16T05:41:35Z", "collection": collection, "representation": "full",
                "detail": "failed" if collection == "error" else "",
            }))
        return items

    rows = []
    while len(rows) < count:
        many = rng.random() < 0.05
        pool = macs(150 if many else 12)
        known = pool[: rng.randint(len(pool) - 10 if many else 0, len(pool))]
        devices = []
        for mac in known:
            peak, current = ordered()
            if many:
                # Enough devices at warning or above to pass the impacted-devices budget.
                peak, current = rng.choice([("warning", "info"), ("critical", "warning"), ("critical", "none")])
            devices.append(DeviceSeverity(mac=mac, site_id=rng.choice(sites), name=rng.choice(["", "", "ap-1", "ap-2", "n" * 128]),
                                          peak=peak, current=current))
        if devices and rng.random() < 0.1:
            devices.append(devices[0].model_copy(update={"site_id": sites[1], "peak": "critical"}))
        items = evidence(rng.randint(0, 8))
        ids = [item.id for item in items] + ["E99"]
        rules = {rng.choice(["wlan-auth", "dns", "switch-port", "wlan-removal", "a-first"]): conclusion(pool, ids)
                 for _ in range(rng.choice([0, 1, 2, 4]))}
        inputs = {
            "coverage": rng.choice(["complete", "partial", "insufficient", "not_applicable"]),
            "monitoring": conclusion(pool, ids) if rng.random() < (0.95 if many else 0.7) else None,
            "deployment": conclusion(pool, ids) if rng.random() < 0.6 else None,
            "rules": rules,
            "agent": agent(pool, ids) if rng.random() < 0.7 else None,
            "evidence": items,
            "devices": devices,
            "core_gaps": gap_texts(),
        }
        try:
            verdict = compose(**inputs).model_dump(mode="json")
        except ValidationError as error:
            verdict = {"error": error.errors()[0]["msg"]}
        # Composition reads an evidence item's id, kind and collection alone; the rest is rebuilt the same way.
        brief = [{key: item.model_dump(mode="json")[key] for key in ("id", "source", "kind", "collection")}
                 for item in items]
        dumped = {
            key: (None if value is None else
                  {name: item.model_dump(mode="json") for name, item in value.items()} if key == "rules" else
                  [item.model_dump(mode="json") if hasattr(item, "model_dump") else item for item in value]
                  if isinstance(value, list) else
                  value.model_dump(mode="json") if hasattr(value, "model_dump") else value)
            for key, value in inputs.items()
        } | {"evidence": brief}
        rows.append({"composition": json.dumps({"inputs": dumped, "verdict": verdict}, ensure_ascii=False)})
    return rows


def guardian_report_rows(count):
    """Run reports: random run documents in every state, with verdicts composed from their own conclusions, and the
    report Python renders from each (without its per-device monitoring section, which this backend replaces)."""
    from datetime import UTC, datetime, timedelta  # noqa: PLC0415

    from beanie import PydanticObjectId  # noqa: PLC0415

    from mist_config_guardian_backend.guardian.composition import compose  # noqa: PLC0415
    from mist_config_guardian_backend.guardian.contracts import (  # noqa: PLC0415
        AgentConclusion,
        ChangeAtom,
        Conclusion,
        Evidence,
        LedgerRow,
        ObligationOutcome,
    )
    from mist_config_guardian_backend.guardian.report import render_report  # noqa: PLC0415
    from mist_config_guardian_backend.models.guardian import GuardianRun  # noqa: PLC0415

    rng = random.Random(20261210)
    bands = ["none", "info", "warning", "critical"]
    site = "978c48e6-6ef6-11e6-8bbf-02e208b2d34f"
    started = datetime(2026, 9, 16, 4, 41, 35, 250000, tzinfo=UTC)

    def ordered():
        peak = rng.choices(bands, weights=[4, 3, 2, 1])[0]
        return peak, rng.choice(bands[: bands.index(peak) + 1])

    def sized():
        # Mostly short lists; now and then one at the display limit or one past it.
        return rng.choices([0, 1, 2, 3, 50, 51], weights=[8, 6, 4, 4, 1, 1])[0]

    def texts():
        return [rng.choice(["read failed", "café gap", "shared gap", "g" * 500]) for _ in range(rng.choice([0, 1, 3]))]

    def conclusion():
        peak, current = ordered()
        return Conclusion.model_validate({
            "statuses": {f"O{index}": {"status": "unsatisfied", "reason": "No outage evaluation covers the site"}
                         for index in range(1, rng.randint(1, 4))},
            "peak": peak, "current": current,
            "findings": [{"text": rng.choice(["AP down", "f" * 500, "line  two"]),
                          "severity": rng.choice(bands), "evidence_ids": rng.choice([[], ["E1"]])}
                         for _ in range(rng.choice([0, 0, 1, 2]))],
            "impacted_devices": [{"mac": f"{rng.randint(1, 30):012x}", "severity": peak}
                                 for _ in range(rng.choice([0, 1]))],
            "gaps": texts(),
        })

    def agent():
        if rng.random() < 0.35:
            return AgentConclusion(concluded=False, reason=rng.choice(["The provider failed: boom", "r" * 300]),
                                   gaps=texts())
        peak, current = ordered()
        return AgentConclusion.model_validate({
            "concluded": True, "peak": peak, "current": current, "confidence": "low",
            "summary": rng.choice(["", "Clients lost service.", "s" * 2000]), "evidence_ids": ["E1"],
            "findings": [{"text": "agent finding", "severity": rng.choice(bands), "evidence_ids": ["E1"]}
                         for _ in range(rng.choice([0, 1]))],
            "gaps": texts(),
        })

    def evidence(total):
        items = []
        for index in range(1, total + 1):
            collection = rng.choice(["complete", "partial", "error"])
            source = rng.choice(["monitoring", "deployment", "rule:dns", "mcp:search_mist_data"])
            kind = ("service_health" if source == "monitoring" else "deployment" if source == "deployment"
                    else rng.choice(["service_health", "configuration"]))
            items.append(Evidence.model_validate({
                "id": f"E{index}", "source": source, "kind": kind, "title": rng.choice(["t", "Evidence title"]),
                "captured_at": started + timedelta(minutes=30),
                "window": rng.choice([None, {"start": started, "end": started + timedelta(minutes=30)}]),
                "scope": {"site_ids": rng.choice([[], [site]]), "device_macs": rng.choice([[], ["0000000000aa"]])},
                "collection": collection, "representation": rng.choice(["full", "digest"]),
                "payload": {"n": index}, "detail": "failed" if collection == "error" else rng.choice(["", "12 rows"]),
            }))
        return items

    def obligation(index):
        return ObligationOutcome.model_validate({
            "obligation": {"id": f"O{index}", "owner": "dns", "change_ref": "A1", "paths": [["dns_servers"]],
                           "role": "observation", "kind": "monitoring", "target": {"site_id": site},
                           "metric": "ap-health", "empty_policy": "not_exercised"},
            "status": rng.choice([{"status": "satisfied", "evidence_ids": ["E1"]},
                                  {"status": "unsatisfied", "reason": "No outage evaluation covers the site"}]),
        })

    original = GuardianRun.get_pymongo_collection
    GuardianRun.get_pymongo_collection = lambda *_: None
    try:
        rows = []
        while len(rows) < count:
            state = rng.choice(["running", "succeeded", "succeeded", "failed", "abandoned"])
            items = evidence(sized())
            monitoring = conclusion() if rng.random() < 0.7 else None
            deployment = conclusion() if rng.random() < 0.6 else None
            rules = {rng.choice(["wlan-auth", "dns", "switch-port"]): conclusion() for _ in range(rng.choice([0, 1, 2]))}
            reported = agent() if rng.random() < 0.7 else None
            coverage = rng.choice(["complete", "partial", "insufficient", "not_applicable"])
            verdict = None
            if state == "succeeded" or rng.random() < 0.1:
                verdict = compose(coverage=coverage, monitoring=monitoring, deployment=deployment, rules=rules,
                                  agent=reported, evidence=items, core_gaps=texts())
            terminal = state != "running"
            run = GuardianRun(
                id=PydanticObjectId(),
                organization_id=PydanticObjectId(),
                investigation_id=PydanticObjectId(),
                audit_id=rng.choice(["audit-1", "6a1b2c3d4e5f"]),
                kind=rng.choice(["early", "final"]),
                attempt=rng.randint(1, 2),
                state=state,
                started_at=started,
                finished_at=started + timedelta(minutes=31) if terminal else None,
                failure_reason=rng.choice(["The Mist read failed", "x  y", "r" * 300])
                if state in ("failed", "abandoned") else None,
                anchor=rng.choice([None, {"changed_at": started - timedelta(minutes=5), "source": "audit"}]),
                as_of=rng.choice([None, started + timedelta(minutes=30)]),
                change=[ChangeAtom(id=f"A{index}", logical_object_id="networktemplate:1", version=3,
                                   attribute="dns_servers", paths=(("dns_servers", "0"),), paths_complete=True)
                        for index in range(1, sized() + 1)],
                change_omitted=rng.choice([0, 0, 4]),
                evidence=items,
                ledger=[LedgerRow.model_validate({"atom_id": "A1", "target": {"site_id": site},
                                                  "resolution": "claimed", "obligation_ids": ["O1"]})
                        for _ in range(sized())],
                ledger_omitted=rng.choice([0, 0, 7]),
                obligations=[obligation(index) for index in range(1, sized() + 1)],
                obligations_omitted=rng.choice([0, 0, 2]),
                monitoring=monitoring,
                deployment=deployment,
                rules=rules,
                agent=reported,
                verdict=verdict,
                budget={"model_turns": rng.randint(0, 10), "mcp_calls": rng.randint(0, 7),
                        "rule_reads": rng.randint(0, 8)},
            )
            report = render_report(run).model_dump(mode="json")
            report.pop("devices")
            dumped = run.model_dump(mode="json", exclude={"id", "revision_id", "created_at", "updated_at",
                                                          "organization_id", "investigation_id"})
            rows.append({"report": json.dumps({"run": dumped, "report": report}, ensure_ascii=False)})
    finally:
        GuardianRun.get_pymongo_collection = original
    return rows


def guardian_repository_rows(count):
    """Guardian lifecycle writes: every repository builder over random identities, kinds, fences and outcomes, with
    the filter and update (or read) Python builds, in canonical extended JSON, or the message it refuses with."""
    from datetime import UTC, datetime, timedelta  # noqa: PLC0415

    from bson import ObjectId, json_util  # noqa: PLC0415
    from bson.json_util import CANONICAL_JSON_OPTIONS  # noqa: PLC0415

    from mist_config_guardian_backend.guardian import repository as repo  # noqa: PLC0415

    rng = random.Random(20261211)

    def ext(value):
        return json.loads(json_util.dumps(value, json_options=CANONICAL_JSON_OPTIONS))

    def oid():
        return ObjectId(bytes(rng.getrandbits(8) for _ in range(12)))

    def when():
        base = datetime(2026, 9, 16, 4, 41, 35, tzinfo=UTC)
        return base + timedelta(milliseconds=rng.randint(-10**8, 10**8))

    def text(low, high):
        alphabet = ["a", "b", " ", "$x", "é", "\n", "\x7f", "\x85", "…"]
        return "".join(rng.choice(alphabet) if rng.random() < 0.05 else rng.choice("abcdefgh $") for _ in range(rng.randint(low, high)))

    def reason():
        roll = rng.random()
        if roll < 0.1:
            return None
        if roll < 0.2:
            return ""
        if roll < 0.3:
            return rng.choice(["x" * 300, "x" * 301, "y" * 400, "y" * 401])
        return text(1, 40)

    def fence(committed=None):
        attempt = None
        if committed is None:
            committed = rng.random() < 0.5
        if committed:
            attempt = rng.choice([1, 2, 2, 1, 0, 3]) if rng.random() < 0.2 else rng.choice([1, 2])
        return {"root_id": oid(), "token": oid(), "attempt": attempt}

    def as_write(write):
        return {"filter": ext(write.filter), "update": ext(write.update), "upsert": write.upsert}

    def as_read(read):
        return {"filter": ext(read.filter), "projection": ext(read.projection), "sort": [list(item) for item in read.sort]}

    def committed_attempt():
        return {"token": oid(), "organization_id": oid(), "investigation_id": oid(), "audit_id": text(1, 12),
                "kind": rng.choice(["early", "final"]), "attempt": rng.choice([1, 2]), "started_at": when(),
                "retained_until": rng.choice([None, when()])}

    builders = ["ensure", "due", "nothing_due", "lease", "release", "commit", "commit_applied", "recover", "expired",
                "claimed", "for_audits", "identity", "runs", "run", "published", "last_failed", "publish_succeeded",
                "publish_failed", "exhaust", "running", "abandoned", "finalize", "abandon"] + ["publish_succeeded", "finalize"] * 3
    rows = []
    for index in range(count):
        name = builders[index % len(builders)]
        args = {}
        try:
            if name == "ensure":
                args = {"organization_id": oid(), "audit_id": text(1, 20), "changed_at": when(),
                        "anchor_known": rng.random() < 0.5, "now": when(), "retained_until": rng.choice([None, when()])}
                out = as_write(repo.ensure_investigation(**args))
            elif name == "due":
                args = {"now": when()}
                out = {"filter": ext(repo.due_candidates_filter(args["now"]))}
            elif name == "nothing_due":
                args = {"root_id": oid()}
                out = as_write(repo.nothing_due(args["root_id"]))
            elif name == "lease":
                args = {"root_id": oid(), "kind": rng.choice(["early", "final"]), "token": oid()}
                out = as_write(repo.lease(args["root_id"], kind=args["kind"], token=args["token"]))
            elif name in {"release", "commit", "commit_applied", "recover", "expired", "claimed", "publish_failed"}:
                args = {"fence": fence()}
                built = repo.ClaimFence(**args["fence"])
                if name == "release":
                    out = as_write(repo.release(built))
                elif name == "commit":
                    args["kind"] = rng.choice(["early", "final"])
                    out = as_write(repo.commit_attempt(built, kind=args["kind"]))
                elif name == "commit_applied":
                    out = {"filter": ext(repo.commit_applied_filter(built))}
                elif name == "recover":
                    out = as_write(repo.recover_uncommitted_claim(built))
                elif name == "expired":
                    out = {"filter": ext(repo.expired_committed_claim_filter(built))}
                elif name == "claimed":
                    args["organization_id"] = oid()
                    out = {"filter": ext(repo.claimed_run(built, organization_id=args["organization_id"]))}
                else:
                    out = as_write(repo.publish_failed_run(built))
            elif name == "for_audits":
                args = {"organization_id": oid(), "audit_ids": [text(1, 8) for _ in range(rng.randint(0, 4))]}
                out = as_read(repo.investigations_for_audits(args["organization_id"], args["audit_ids"]))
            elif name == "identity":
                args = {"organization_id": oid(), "audit_id": text(1, 10)}
                out = as_read(repo.investigation_identity(args["organization_id"], args["audit_id"]))
            elif name == "runs":
                args = {"root_id": oid(), "organization_id": oid()}
                out = as_read(repo.investigation_runs(args["root_id"], organization_id=args["organization_id"]))
            elif name == "run":
                args = {"run_id": oid(), "root_id": oid(), "organization_id": oid()}
                out = as_read(repo.run_in_investigation(args["run_id"], root_id=args["root_id"],
                                                        organization_id=args["organization_id"]))
            elif name == "published":
                args = {"pointers": [[oid(), oid()] for _ in range(rng.randint(1, 4))], "organization_id": oid()}
                out = as_read(repo.published_runs([tuple(p) for p in args["pointers"]],
                                                  organization_id=args["organization_id"]))
            elif name == "last_failed":
                args = {"root_id": oid(), "organization_id": oid()}
                out = as_read(repo.last_failed_final_run(args["root_id"], organization_id=args["organization_id"]))
            elif name == "publish_succeeded":
                args = {"fence": fence(rng.random() < 0.9), "kind": rng.choice(["early", "final"])}
                built = repo.ClaimFence(**args["fence"])
                run_id = built.token if rng.random() < 0.9 else oid()
                run_kind = args["kind"] if rng.random() < 0.9 else rng.choice(["early", "final"])
                args["result"] = {"run_id": run_id, "run_kind": run_kind, "summary": "$peak " + text(0, 10),
                                  "evaluated_at": when(), "impacted_devices": [], "impacted_device_count": 0}
                if args["kind"] == "final":
                    args["status_reason"] = reason() if rng.random() < 0.6 else text(1, 30)
                else:
                    args["status_reason"] = None if rng.random() < 0.85 else text(1, 10)
                out = as_write(repo.publish_succeeded_run(built, kind=args["kind"], result=args["result"],
                                                          status_reason=args["status_reason"]))
            elif name == "exhaust":
                args = {"root_id": oid(), "last_failure_reason": reason() or ""}
                out = as_write(repo.exhaust_final_attempts(args["root_id"], last_failure_reason=args["last_failure_reason"]))
            elif name in {"running", "abandoned"}:
                args = {"attempt": committed_attempt(), "now": when()}
                built = repo.CommittedAttempt(**args["attempt"])
                document = (repo.running_run_document if name == "running" else repo.abandoned_run_document)(built, now=args["now"])
                out = {"document": ext(document)}
            elif name == "finalize":
                state = rng.choice(["succeeded", "failed", "succeeded", "failed", "abandoned"])
                names = sorted(repo.RUN_OUTCOME_FIELDS)
                fields = {}
                for field in rng.sample(names, rng.randint(0, 6)):
                    fields[field] = rng.choice([None, 3, text(0, 6), {"$set": "x", "n": [1, "$y"]}, [{"a": when()}]])
                if state == "succeeded" and rng.random() < 0.85:
                    fields["verdict"] = {"peak": "none", "summary": "$verdict"}
                if rng.random() < 0.12:
                    fields[rng.choice(["state", "verdicts", "_id", "zeta"])] = 1
                failure = reason() if state != "succeeded" or rng.random() < 0.25 else None
                args = {"token": oid(), "state": state, "fields": fields, "failure_reason": failure}
                out = as_write(repo.finalize_run(args["token"], state=state, fields=fields, failure_reason=failure))
            else:
                args = {"token": oid()}
                out = as_write(repo.abandon_running_run(args["token"]))
        except ValueError as error:
            out = {"error": str(error)}
        rows.append({"builder": name, "args": ext(args), **out})
    return rows


def guardian_plugin_rows(count):
    """Rule plug-in runs: random change sets of WLANs, switch ports and DNS settings, the expected devices, and every
    plug-in planned, collected through a Reader whose rule transport answers each read from its path and window, and
    evaluated. The answers are recorded in call order, so a replay hands them back in the same order."""
    import asyncio  # noqa: PLC0415
    from datetime import UTC, datetime, timedelta  # noqa: PLC0415

    from pydantic import ValidationError  # noqa: PLC0415
    from pydantic_core import to_json  # noqa: PLC0415

    from mist_config_guardian_backend.guardian.change import ObjectChange, build_change_set  # noqa: PLC0415
    from mist_config_guardian_backend.guardian.contracts import ExpectedDevice  # noqa: PLC0415
    from mist_config_guardian_backend.guardian.evidence import EvidenceRegistry  # noqa: PLC0415
    from mist_config_guardian_backend.guardian.plugins import PLUGINS, base  # noqa: PLC0415
    from mist_config_guardian_backend.guardian.reader import (  # noqa: PLC0415
        Reader,
        SiteAuthority,
        TransportError,
        evidence_windows,
    )

    rng = random.Random(20261201)
    org = "4ac1dcf4-9d8b-7211-65c4-057819f0862b"
    sites = ["978c48e6-6ef6-11e6-8bbf-02e208b2d34f", "a1b2c3d4-0000-1111-2222-333344445555"]
    wlan_ids = ["8c1a7c3e-0000-4000-8000-000000000001", "8c1a7c3e-0000-4000-8000-000000000002",
                "8c1a7c3e-0000-4000-8000-000000000003"]
    aps = ["5c5b35000001", "5c5b35000002", "5c5b35000003", "5c5b35000004"]
    switches = ["d0dd49000001", "d0dd49000002"]
    gateways = ["3c08cd000001"]
    clients = ["a0b1c2000001", "a0b1c2000002", "a0b1c2000003", "a0b1c2000004", "a0b1c2000005"]
    ports = ["ge-0/0/1", "ge-0/0/2", "xe-0/1/0", "et-1/0/47", "ge-0/0/1-3", "ge-0/0/1,ge-0/0/4", "ae0",
             "ge-1000/0/1", "Ge-0/0/1"]
    secret = "s3cr3t-T0KEN-value"

    def colon(mac):
        return ":".join(mac[i:i + 2] for i in range(0, 12, 2))

    def variant(mac):
        if rng.random() < 0.03:
            return rng.choice(["zz", None, 5])
        return rng.choice([mac, mac, mac, mac.upper(), colon(mac), colon(mac).upper()])

    def wlan_config():
        config = {"ssid": rng.choice(["Corp", "Guest", "IoT"])}
        if rng.random() < 0.85:
            config["enabled"] = rng.choice([True, False])
        if rng.random() < 0.5:
            config["auth"] = rng.choice([{"type": "psk", "psk": "x"}, {"type": "eap"}, {"type": "open"}])
        for key, values in (("auth_servers", [[{"host": "10.0.0.1"}], [{"host": "10.0.0.2"}], []]),
                            ("auth_servers_timeout", [5, 10]), ("dynamic_psk", [{"enabled": True}, {"enabled": False}]),
                            ("vlan_id", [10, 20]), ("dns_server_rewrite", [{"enabled": True}, None]),
                            ("no_static_dns", [True, False]), ("auth_server_selection", ["ordered", "unordered"])):
            if rng.random() < 0.15:
                config[key] = rng.choice(values)
        return config

    def wlan_mutate(before):
        after = dict(before)
        for _ in range(rng.randint(1, 3)):
            key = rng.choice(["enabled", "enabled", "auth", "auth_servers", "dynamic_psk", "vlan_id", "ssid",
                              "no_static_dns", "auth_servers_nas_id"])
            after[key] = {
                "enabled": not after.get("enabled", True) if rng.random() < 0.8 else rng.choice([True, False, None]),
                "auth": rng.choice([{"type": "psk", "psk": "y"}, {"type": "eap"}]),
                "auth_servers": [{"host": f"10.0.0.{rng.randint(1, 9)}"}],
                "dynamic_psk": {"enabled": rng.choice([True, False])},
                "vlan_id": rng.randint(1, 99),
                "ssid": rng.choice(["Corp2", "Guest2"]),
                "no_static_dns": rng.choice([True, False]),
                "auth_servers_nas_id": "nas",
            }[key]
        return after

    def port_config(names):
        return {name: {"usage": "ap", "disabled": rng.choice([True, False]), "poe_disabled": rng.choice([True, False])}
                for name in names}

    def device_config():
        config = {"name": "sw"}
        names = rng.sample(ports[:4] if rng.random() < 0.75 else ports, rng.randint(1, 3))
        config[rng.choice(["port_config", "port_config", "port_config_overwrite"])] = port_config(names)
        if rng.random() < 0.25:
            config["ip_config"] = {"dns": ["8.8.8.8"], "type": "dhcp"}
        if rng.random() < 0.2:
            config["dns_servers"] = ["1.1.1.1"]
        return config

    def device_mutate(before):
        after = json.loads(json.dumps(before))
        for container in ("port_config", "port_config_overwrite"):
            for entry in after.get(container, {}).values():
                for key in ("disabled", "poe_disabled"):
                    if rng.random() < 0.5:
                        entry[key] = not entry[key]
                if rng.random() < 0.1:
                    entry["usage"] = "trunk"
        if rng.random() < 0.15:
            after.setdefault("port_config", {})[rng.choice(ports)] = {"disabled": True}
        if "ip_config" in after and rng.random() < 0.6:
            after["ip_config"]["dns"] = ["9.9.9.9"]
        if rng.random() < 0.2:
            after["dns_servers"] = ["8.8.4.4"]
        return after

    def objects():
        made = []
        for position in range(rng.randint(1, 4)):
            roll = rng.random()
            odd = rng.random() < 0.1
            if roll < 0.45:
                scope = "org" if rng.random() < 0.12 else "site"
                before = wlan_config()
                after = wlan_mutate(before)
                kind = rng.random()
                if kind < 0.12:
                    after = {}
                elif kind < 0.2:
                    before = {}
                made.append({
                    "logical_object_id": f"lo{9 - position}", "scope": scope, "object_type": "wlans",
                    "name": rng.choice(["Corp", "Guest WLAN", "n" * 140, "café"]), "version": rng.randint(1, 3),
                    "before": before, "after": after,
                    "site_id": rng.choice([None, ""]) if odd else (None if scope == "org" else rng.choice(sites)),
                    "device_mac": None,
                    "mist_id": None if odd and rng.random() < 0.5 else rng.choice(wlan_ids),
                })
            elif roll < 0.85:
                before = device_config()
                after = device_mutate(before)
                made.append({
                    "logical_object_id": f"lo{9 - position}", "scope": "site", "object_type": "devices",
                    "name": "switch", "version": rng.randint(1, 3), "before": before, "after": after,
                    "site_id": rng.choice([None, ""]) if odd else rng.choice(sites),
                    "device_mac": rng.choice([*switches * 5, aps[0], "0011223344ff"]) if not odd or
                    rng.random() < 0.5 else None,
                    "mist_id": None,
                })
            else:
                scope, object_type, key, value = rng.choice([
                    ("org", "networktemplates", "dns_servers", ["1.1.1.1"]),
                    ("org", "deviceprofiles", "ip_config", {"dns": ["1.1.1.1"]}),
                    ("site", "settings", "switch", {"dns_servers": ["1.1.1.1"]}),
                    ("org", "gatewaytemplates", "dnsOverride", True),
                    ("org", "mxedges", "oob_ip_config", {"dns": ["1.1.1.1"]}),
                ])
                made.append({
                    "logical_object_id": f"lo{9 - position}", "scope": scope, "object_type": object_type,
                    "name": "dns", "version": 1, "before": {key: value}, "after": {key: rng.choice([None, "x"])},
                    "site_id": rng.choice(sites) if scope == "site" else None, "device_mac": None, "mist_id": None,
                })
        return made

    def devices():
        pool = ([(mac, "ap") for mac in aps] + [(mac, "switch") for mac in switches]
                + [(mac, "gateway") for mac in gateways])
        chosen = rng.sample(pool, rng.randint(0, len(pool)))
        if rng.random() < 0.8:
            chosen = [item for item in chosen if item[1] != "switch"] + [(mac, "switch") for mac in switches]
        return [{"mac": mac, "site_id": rng.choice(sites), "device_type": kind if rng.random() < 0.9 else None}
                for mac, kind in chosen]

    def moment(value):
        return value.timestamp()

    def at(start, end):
        # Seconds within a window, now and then on its edges or just outside, sometimes fractional.
        roll = rng.random()
        if roll < 0.08:
            return moment(start) - rng.choice([1, 0.5, 600])
        if roll < 0.15:
            return moment(end) + rng.choice([1, 0.5])
        if roll < 0.22:
            return rng.choice([moment(start), moment(end)])
        value = moment(start) + rng.random() * (moment(end) - moment(start))
        return rng.choice([float(int(value)), round(value, 3), value, int(value)])

    def results(rows):
        roll = rng.random()
        if roll < 0.06:
            return rng.choice(["connection reset", f"HTTP 500 {secret}", ""])
        if roll < 0.1:
            return rng.choice([{"results": "x"}, {"other": []}, {"results": rows, "total": len(rows) + 3}, []])
        payload = {"results": rows}
        if rng.random() < 0.2:
            payload["total"] = len(rows)
        return payload

    def wlan_id(params):
        roll = rng.random()
        if roll < 0.015:
            return rng.choice(wlan_ids)
        if roll < 0.02:
            return rng.choice([None, "", 5])
        return params.get("wlan_id")

    def sessions(windows, params):
        rows = []
        for _ in range(rng.choice([0, 1, 2, 4, 8])):
            row = {"mac": variant(rng.choice(clients)), "ap": variant(rng.choice(aps)), "wlan_id": wlan_id(params)}
            if base.mac(row["mac"]) is None:
                row["ap"] = None
            connect = at(windows.combined.start - timedelta(minutes=30), windows.changed_at)
            disconnect = at(windows.changed_at, windows.after.end)
            if rng.random() < 0.3:
                connect, disconnect = disconnect, connect
            row["connect"] = connect if rng.random() > 0.05 else rng.choice([None, "1", True])
            row["disconnect"] = disconnect if rng.random() > 0.05 else rng.choice([None, "1"])
            if row["wlan_id"] is None:
                row.pop("wlan_id")
            rows.append(row)
        return results(rows)

    def auth_events(windows, params, window):
        rows = []
        span = windows.before if window == "before" else windows.after
        for _ in range(rng.choice([0, 1, 2, 3, 6, 10])):
            row = {
                "type": rng.choice(["CLIENT_AUTHENTICATED", "CLIENT_AUTH_ASSOCIATION", "CLIENT_AUTH_REASSOCIATION"]
                                   if window == "before" and rng.random() < 0.6 else
                                   ["CLIENT_AUTHENTICATED", "CLIENT_AUTH_ASSOCIATION", "CLIENT_AUTH_REASSOCIATION",
                                    "MARVIS_EVENT_CLIENT_AUTH_FAILURE", "MARVIS_EVENT_CLIENT_AUTH_DENIED",
                                    "MARVIS_EVENT_CLIENT_MAC_AUTH_FAILURE", "CLIENT_DEAUTHENTICATED", None]),
                "mac": variant(rng.choice(clients[:3])) if rng.random() < 0.99 else None,
                "timestamp": float(int(at(span.start, span.end))) if rng.random() > 0.01 else None,
                "ap": variant(rng.choice(aps)),
                "wlan_id": wlan_id(params),
            }
            rows.append({key: value for key, value in row.items() if value is not None or rng.random() < 0.3})
        if rows and rng.random() < 0.1:
            twin = dict(rows[0])
            twin["type"] = rng.choice(["CLIENT_AUTHENTICATED", "MARVIS_EVENT_CLIENT_AUTH_FAILURE"])
            rows.append(twin)
        return results(rows)

    def port_events(windows, params, planned):
        rows = []
        port = planned if planned and rng.random() < 0.9 else rng.choice(ports[:4])

        def inside(start, end):
            return at(start, end) if rng.random() < 0.1 else (
                moment(start) + rng.random() * (moment(end) - moment(start)))

        def event(kind, start, end):
            return {
                "type": kind,
                "port_id": port if rng.random() < 0.95 else "ge-0/0/9",
                "mac": variant(params.get("mac")) if rng.random() < 0.98 else variant(rng.choice(switches)),
                "timestamp": rng.choice([float(int(inside(start, end))), round(inside(start, end), 6)])
                if rng.random() > 0.01 else None,
            }

        if rng.random() < 0.5:
            # A story: service before the change, a loss after it, and sometimes a recovery later.
            link = rng.random() < 0.5
            up, down = ("SW_PORT_UP", "SW_PORT_DOWN") if link else ("SW_POE_PORT_ENABLED", "SW_POE_PORT_DISABLED")
            if rng.random() < 0.85:
                rows.append(event(up if rng.random() < 0.85 else down, windows.before.start, windows.changed_at))
            rows.append(event(down, windows.changed_at, windows.after.end))
            if rng.random() < 0.4:
                loss = rows[-1]["timestamp"] if isinstance(rows[-1]["timestamp"], float) else moment(windows.changed_at)
                rows.append(event(up, datetime.fromtimestamp(loss, tz=UTC) + timedelta(seconds=1), windows.after.end))
            if rng.random() < 0.3:
                rows.append(event(rng.choice(["SW_PORT_DOWN", "SW_PORT_UP", "SW_POE_PORT_DISABLED", "SW_CONFIGURED"]),
                                  windows.combined.start, windows.combined.end))
        else:
            for _ in range(rng.choice([0, 1, 2, 3, 5, 8])):
                rows.append(event(rng.choice(["SW_PORT_DOWN", "SW_PORT_UP", "SW_POE_PORT_DISABLED",
                                              "SW_POE_PORT_ENABLED", "SW_PORT_DOWN", "SW_POE_PORT_DISABLED",
                                              "SW_CONFIGURED"]), windows.combined.start, windows.combined.end))
        rows.sort(key=lambda row: row["timestamp"] if isinstance(row["timestamp"], (int, float)) else 0)
        if rows and rng.random() < 0.06:
            twin = dict(rows[-1])
            twin["type"] = rng.choice(["SW_PORT_UP", "SW_POE_PORT_ENABLED"])
            rows.append(twin)
        if rows and rng.random() < 0.06:
            rows.append(dict(rows[0]))
        return results(rows)

    def port_snapshot(windows, params):
        rows = []
        for _ in range(rng.choice([0, 1, 1, 1, 1, 2])):
            offset = rng.choice([0, 1, 30, 30, 120, 299.5, 300, 300.001, 900, -5])
            rows.append({
                "port_id": params.get("port_id"), "mac": params.get("mac"),
                "poe_on": rng.choice([True, True, True, False, "true", None]),
                "power_draw": rng.choice([0, 4.5, 12.25, 12.25, None, "3"]),
                "timestamp": rng.choice([moment(windows.changed_at) - offset, moment(windows.changed_at) - offset,
                                         0, None]),
                "neighbor_mac": rng.choice(aps), "neighbor_port_id": "eth0",
            })
        return results(rows)

    def access_points(target_mac, target_port):
        if rng.random() < 0.05:
            return rng.choice(["connection reset", {"x": 1}])
        rows = []
        for _ in range(rng.choice([0, 1, 2, 3, 50, 51])):
            link = {"chassis_id": rng.choice([target_mac, colon(target_mac or "000000000000"), switches[0],
                                              None]),
                    "port_id": rng.choice([target_port, target_port, "ge-0/0/9"])}
            row = {"mac": variant(rng.choice(aps)), "type": "ap", "site_id": rng.choice(sites)}
            if rng.random() < 0.6:
                row["lldp_stat"] = link if rng.random() > 0.1 else "x"
            else:
                row["lldp_stats"] = {"0": link, "1": {"chassis_id": "x"}} if rng.random() > 0.1 else [link]
            rows.append(row)
        return rows

    class Rules:
        def __init__(self, windows, ports_of):
            self.windows = windows
            self.ports_of = ports_of
            self.requests = []
            self.answers = []

        async def fetch(self, path, params, *, timeout, max_bytes):
            self.requests.append(["fetch", path, dict(params), timeout, max_bytes])
            window = None
            if "start" in params:
                window = "before" if int(params["start"]) < self.windows.changed_at.timestamp() - 1 else "after"
            if path.endswith("/clients/sessions/search"):
                answer = sessions(self.windows, params)
            elif path.endswith("/clients/events/search"):
                answer = auth_events(self.windows, params, window)
            elif path.endswith("/devices/events/search"):
                answer = port_events(self.windows, params, self.ports_of()[1])
            elif path.endswith("/stats/ports/search"):
                answer = port_snapshot(self.windows, params)
            elif path.endswith("/stats/devices"):
                answer = access_points(*self.ports_of())
            else:
                answer = {"results": []}
            self.answers.append(answer)
            if isinstance(answer, str):
                raise TransportError(answer)
            return answer

    async def run(made, expected):
        changed_at = datetime(2026, 9, 16, 4, 41, 35, rng.choice([0, 0, 999999, 500000]), tzinfo=UTC)
        as_of = changed_at + timedelta(minutes=rng.choice([5, 30, 60, 90]))
        windows = evidence_windows(changed_at, as_of)
        change = build_change_set([ObjectChange(**item) for item in made])
        device_list = [ExpectedDevice(**item) for item in expected]
        authority = {"site_ids": sorted(rng.choice([sites, sites, sites, [sites[0]], [sites[1]]])),
                     "org_wide": rng.random() < 0.3}
        state = {}
        has_rules = rng.random() < 0.97
        rules = Rules(windows, lambda: (state.get("mac"), state.get("port")))
        reader = Reader(
            org_id=org,
            authority=SiteAuthority(site_ids=frozenset(authority["site_ids"]), org_wide=authority["org_wide"]),
            windows=windows,
            registry=EvidenceRegistry(),
            deadlines={"rule": 1000.0, "agent": 1000.0},
            rule_allowances=base.rule_allowances(PLUGINS),
            mcp_transport=None,
            rule_transport=rules if has_rules else None,
            clock=lambda: 0.0,
            secrets=[secret],
        )
        # The neighbour answer names the planned port, which the switch rule's plan fixes before it reads.
        for plugin in PLUGINS:
            if plugin.id == "switch-port":
                try:
                    plan = plugin.plan(change, device_list)
                except Exception:  # noqa: BLE001
                    plan = None
                if plan is not None and getattr(plan, "port_id", None):
                    state["mac"], state["port"] = plan.device_mac, plan.port_id
        result = await base.run_rules(PLUGINS, change, device_list, reader)
        return {
            "org": org,
            "authority": authority,
            "changed_at": changed_at.isoformat().replace("+00:00", "Z"),
            "as_of": as_of.isoformat().replace("+00:00", "Z"),
            "rules": has_rules,
            "answers": rules.answers,
            "requests": rules.requests,
            "plans": {key: plan.model_dump(mode="json") for key, plan in result.plans.items()},
            "evidence": {key: [to_json(item).decode() for item in items] for key, items in result.evidence.items()},
            "conclusions": {key: to_json(item).decode() for key, item in result.conclusions.items()},
        }

    rows = []
    built = 0
    while len(rows) < count:
        made = objects()
        expected = devices()
        try:
            build_change_set([ObjectChange(**item) for item in made])
            [ExpectedDevice(**item) for item in expected]
        except (ValueError, ValidationError, IndexError):
            continue
        built += 1
        session = asyncio.run(run(made, expected))
        session["changes"] = [item | {"before": json.dumps(item["before"]), "after": json.dumps(item["after"])}
                              for item in made]
        session["devices"] = expected
        rows.append({"session": json.dumps(session, ensure_ascii=False)})
    return rows


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "crates/guardian-core/tests/data")
