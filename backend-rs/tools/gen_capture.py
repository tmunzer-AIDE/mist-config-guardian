"""Run Python's webhook processing over generated scenarios and write what it recorded, for the Rust capture test.

Run from backend-rs/ with the Python backend's environment and a MongoDB it may write to:

    MONGODB_URL=mongodb://localhost:27017 uv run --project ../backend python tools/gen_capture.py OUT_DIR

Each scenario is a sequence of steps against one organization: set what the fake Mist API answers, deliver a signed
webhook through the real ingestion service and process its receipts with the real processing service, process every
receipt again, rewrite stored digests the way older releases wrote them (or as nothing reproduces) and run the digest
migration, take a snapshot, strip change-group projections back to what older releases stored, or run the projection
backfill. After the last step the database is
dumped in a form free of generated identifiers and clocks. The Rust test replays the same steps against its own
database and fake Mist, and must dump the same thing.

Processing runs as far as the Rust port goes: deployment monitoring and Guardian are replaced by no-ops here, and are
compared when they are ported. Without monitoring sessions, every change group is projected without them.
"""

import asyncio
import base64
import contextlib
import hashlib
import hmac
import json
import os
import random
import sys
from pathlib import Path
from unittest.mock import AsyncMock

TEST_KEY = "golden-test-key-not-a-secret"
os.environ["CREDENTIAL_ENCRYPTION_KEY"] = TEST_KEY
os.environ["GUARDIAN_ENABLED"] = "false"

import httpx  # noqa: E402
from beanie import init_beanie  # noqa: E402
from pymongo import AsyncMongoClient  # noqa: E402
from pymongo.errors import DuplicateKeyError  # noqa: E402

from mist_config_guardian_backend.config import get_settings  # noqa: E402
from mist_config_guardian_backend.integrations import mist_config  # noqa: E402
from mist_config_guardian_backend.models import document_models  # noqa: E402
from mist_config_guardian_backend.models.organization import Organization, OrganizationStatus  # noqa: E402
from mist_config_guardian_backend.models.snapshot import (  # noqa: E402
    LogicalObject,
    ObjectIncarnation,
    ObjectVersion,
    SnapshotKind,
    SnapshotManifest,
    SnapshotStatus,
)
from mist_config_guardian_backend.models.webhook import AuditChangeGroup, WebhookReceipt  # noqa: E402
from mist_config_guardian_backend.security.credentials import CredentialVault  # noqa: E402
from mist_config_guardian_backend.services import webhook_processing  # noqa: E402
from mist_config_guardian_backend.services.monitoring import MonitoringEventService  # noqa: E402
from mist_config_guardian_backend.services.webhooks import WebhookIngestionService  # noqa: E402
from mist_config_guardian_backend.snapshots.canonical import configuration_hash, legacy_configuration_hash  # noqa: E402
from mist_config_guardian_backend.services.snapshots import SnapshotService  # noqa: E402
from mist_config_guardian_backend.tasks import change_groups as change_group_tasks  # noqa: E402
from mist_config_guardian_backend.tasks import hashes as hash_tasks  # noqa: E402
from mist_config_guardian_backend.snapshots.registry import (  # noqa: E402
    DEFAULT_IGNORED_FIELDS,
    ORG_OBJECTS,
    SITE_OBJECTS,
    get_definition,
)
from mist_config_guardian_backend.snapshots.secrets import reveal_configuration  # noqa: E402
from mist_config_guardian_backend.webhooks.signatures import SignatureVersion  # noqa: E402

rnd = random.Random(20261129)
vault = CredentialVault(get_settings())

ORG = "8a3e5f2c-1b2d-4c3e-9f40-0000000000aa"
SECRET = "capture-webhook-secret"
TOKEN = "capture-token-not-a-secret"
SITES = ["5f1c0b2e-7a3d-4e5f-8a6b-000000000001", "5f1c0b2e-7a3d-4e5f-8a6b-000000000002"]
IDS = [f"0c9d8e7f-6a5b-4c3d-8e2f-{n:012x}" for n in range(1, 25)]
NAMES = ["guest", "corp", "corp", "Lab AP", " padded ", "日本", "", "iot"]

# What the fake Mist serves: (scope, key, singleton, noun, request type parameter).
KINDS = [
    ("org", "wlans", False, "WLAN", None),
    ("org", "sites", False, "Site", None),
    ("org", "deviceprofiles", False, "Device Profile", "ap"),
    ("org", "switchprofiles", False, "Device Profile", "switch"),
    ("org", "hubprofiles", False, "Device Profile", "gateway"),
    ("org", "settings", True, None, None),
    ("site", "wlans", False, "WLAN", None),
    ("site", "maps", False, "Map", None),
    ("site", "devices", False, "Device", "all"),
    ("site", "settings", True, "Site Settings", None),
    # Outside network service: their change groups are excluded from impact validation.
    ("org", "webhooks", False, "Webhook", None),
    ("org", "alarmtemplates", False, "Alarm Template", None),
]
ID_FIELD = {"wlans": "wlan_id", "maps": "map_id", "devices": "device_id", "deviceprofiles": "deviceprofile_id",
            "switchprofiles": "deviceprofile_id", "hubprofiles": "deviceprofile_id", "sites": "site_id",
            "webhooks": "webhook_id", "alarmtemplates": "alarmtemplate_id"}


def route(scope, key, site):
    definition = get_definition(scope, key)
    path = definition.path(org_id=ORG, site_id=site)
    params = "&".join(f"{k}={v}" for k, v in definition.request_params)
    return f"{path}?{params}"


def leaf():
    return rnd.choice([0, 1, 1.0, -0.0, 2**40, 3_000_000_000, 0.1, 1e-7, 1e16, True, False, None, "text", "é😀", "",
                       rnd.choice(IDS), rnd.randint(-5, 5), rnd.uniform(-10, 10)])


def configuration(key, object_id, site):
    config = {}
    if object_id is not None:
        config["id"] = object_id
    name_field = "ssid" if key == "wlans" else "name"
    if rnd.random() < 0.9:
        config[name_field] = rnd.choice(NAMES)
    for field in rnd.sample(["vlan_id", "enabled", "radius", "auth", "tags", "port_config", "band", "nested"],
                            rnd.randint(1, 5)):
        if field == "auth":
            config[field] = {"type": "psk", "psk": rnd.choice(["hunter2", "", "日本語"])}
        elif field == "radius":
            config[field] = [{"host": "10.0.0.1", "secret": rnd.choice(["s3cret", ""])}, {"password": 5}]
        elif field == "tags":
            config[field] = [leaf() for _ in range(rnd.randint(0, 3))]
        elif field == "nested":
            config[field] = {"a": leaf(), "site_id": rnd.choice(IDS), "tag_uuid": rnd.choice(IDS), "b": [leaf()]}
        else:
            config[field] = leaf()
    config["modified_time"] = rnd.randint(1_600_000_000, 1_800_000_000)
    if key == "wlans" and rnd.random() < 0.3:
        config["portal_sso_url"] = f"https://portal/{rnd.randint(0, 9)}"
    if site is not None and rnd.random() < 0.5:
        config["site_id"] = site
    if key in ("sites", "devices") and rnd.random() < 0.5:
        config["notes"] = rnd.choice(NAMES)
    return config


def mutate(config):
    """A change Mist might make, including ones that change nothing the hash sees."""
    r = rnd.random()
    keys = [k for k in config if k not in ("id",)]
    if r < 0.2:
        config["modified_time"] = rnd.randint(1_600_000_000, 1_800_000_000)
    elif r < 0.3 and "portal_sso_url" in config:
        config["portal_sso_url"] += "x"
    elif r < 0.45 and keys:
        config[rnd.choice(keys)] = leaf()
    elif r < 0.55 and keys:
        del config[rnd.choice(keys)]
    elif r < 0.65:
        config[rnd.choice(["new_field", "vlan_id"])] = None
    elif r < 0.7:
        # Descriptive metadata only, which is outside network service for sites and devices.
        config["ssid" if "ssid" in config else rnd.choice(["name", "notes"])] = rnd.choice(NAMES) + "x"
    elif r < 0.75:
        # 1 and 1.0 and True compare equal in Python but hash differently.
        for k, v in list(config.items()):
            if v is True:
                config[k] = 1
            elif isinstance(v, int) and not isinstance(v, bool):
                config[k] = float(v)
    else:
        config["vlan_id"] = rnd.randint(1, 4094)


def render(objects, singleton, clean):
    """One route's answer: pages, transient failures, or a broken reply; only pages when ``clean``."""
    r = 1.0 if clean else rnd.random()
    fail_first = []
    if r < 0.08:
        fail_first = [{"status": rnd.choice([500, 503, 429]), "headers": rnd.choice([{}, {"Retry-After": "0"}])}]
    elif r < 0.11:
        return {"pages": [], "fail_first": [{"status": 502, "headers": {}}] * 3}
    elif r < 0.13:
        return {"pages": [{"status": 200, "headers": {}, "body": "not json"}], "fail_first": []}
    elif r < 0.15:
        return {"pages": [{"status": 200, "headers": {}, "body": "{}" if not singleton else "[]"}], "fail_first": []}
    elif r < 0.17:
        return {"pages": [{"status": 403, "headers": {}, "body": "{\"detail\": \"no\"}"}], "fail_first": []}
    if singleton:
        body = json.dumps(objects[0] if objects else {}, ensure_ascii=rnd.random() < 0.5)
        return {"pages": [{"status": 200, "headers": {}, "body": negative_zero(body)}], "fail_first": fail_first}
    items = list(objects)
    if rnd.random() < 0.1:
        items.append(rnd.choice(["junk", 5, None]))
    if rnd.random() < 0.3 and len(items) > 1:
        size = rnd.randint(1, len(items) - 1)
        chunks = [items[i:i + size] for i in range(0, len(items), size)]
        total = str(len(items))
        headers = {"X-Page-Total": total, "X-Page-Limit": str(size)} if rnd.random() < 0.5 else {"X-Page-Total": total}
        # Without a limit header the page's own length stands in for it.
        pages = [{"status": 200, "headers": headers, "body": negative_zero(json.dumps(c))} for c in chunks]
    else:
        pages = [{"status": 200, "headers": {}, "body": negative_zero(json.dumps(items))}]
    return {"pages": pages, "fail_first": fail_first}


def negative_zero(body):
    """Mist may write a zero as -0, which json.loads reads as the integer 0."""
    return body.replace(": 0,", ": -0,", 1) if rnd.random() < 0.3 else body


def new_state():
    state = {}
    for scope, key, singleton, _noun, _param in KINDS:
        for site in (SITES if scope == "site" else [None]):
            if singleton:
                state[(scope, key, site)] = [configuration(key, None, site)]
            else:
                ids = rnd.sample(IDS, rnd.randint(0, 3)) if key != "sites" else list(SITES)
                state[(scope, key, site)] = [configuration(key, i, site) for i in ids]
                if key == "sites" and rnd.random() < 0.1:
                    # A snapshot skips a site Mist lists without an id, and records that it did.
                    state[(scope, key, site)].append(configuration(key, None, None))
    return state


def evolve(state):
    for objects in state.values():
        for config in objects:
            if rnd.random() < 0.7:
                mutate(config)
        if rnd.random() < 0.15 and len(objects) > 0 and objects[0].get("id"):
            objects.pop(rnd.randrange(len(objects)))
        elif rnd.random() < 0.15 and objects and objects[0].get("id") and objects[0]["id"] not in SITES:
            key = "wlans" if objects[0].get("ssid") is not None else "maps"
            objects.append(configuration(key, rnd.choice(IDS), objects[0].get("site_id")))


def mist_step(state, clean=None):
    # A clean Mist answers everything, so a snapshot can complete.
    clean = rnd.random() < 0.35 if clean is None else clean
    routes = {route(scope, key, site): render(objects, get_definition(scope, key).is_list is False, clean)
              for (scope, key, site), objects in state.items()}
    # Everything else a snapshot reads: mostly empty or a bare singleton, sometimes missing (404).
    others = [(d, None) for d in ORG_OBJECTS] + [(d, site) for d in SITE_OBJECTS for site in SITES]
    for definition, site in others:
        key = route(definition.scope, definition.key, site)
        if key not in routes and (clean or rnd.random() < 0.9):
            body = "[]" if definition.is_list else json.dumps({"name": rnd.choice(NAMES), "enabled": rnd.random() < 0.5})
            routes[key] = {"pages": [{"status": 200, "headers": {}, "body": body}], "fail_first": []}
    return {"routes": routes}


def audit_event(state, n):
    scope, key, singleton, noun, _ = rnd.choices(KINDS, weights=[4, 2, 1, 1, 1, 1, 4, 3, 2, 2, 1, 1])[0]
    site = rnd.choice(SITES) if scope == "site" else None
    objects = state[(scope, key, site)]
    target = rnd.choice(objects) if objects else {}
    object_id = target.get("id") or rnd.choice(IDS)
    name = target.get("ssid", target.get("name")) or "nameless"
    verb = rnd.choice(["Update", "Update", "Add", "Delete", "Remove", "Modify"])
    event = {"id": f"evt-{n}", "audit_id": f"aud-{rnd.randint(0, 6)}" if rnd.random() < 0.6 else None}
    r = rnd.random()
    if key == "settings" and scope == "site":
        event["message"] = "Update Site Settings"
    elif key == "settings":
        event.update({"object": "settings", "message": "Update Org Settings"})
    elif r < 0.35:
        event[ID_FIELD[key]] = rnd.choice([object_id, object_id, "None"])
        event["message"] = f'{verb} {noun} "{name}"'
    elif r < 0.5:
        event.update({"object": key, "id": object_id, "message": f"{verb} {noun} {object_id}"})
    else:
        event["message"] = f'{verb} {noun} "{name}"'
    if site is not None or (key == "sites" and rnd.random() < 0.8):
        event["site_id"] = site or object_id
    for field in rnd.sample(["admin_name", "admin_id", "user", "method", "src", "timestamp", "when"], rnd.randint(0, 4)):
        if field in ("timestamp", "when"):
            event[field] = rnd.choice([rnd.uniform(1.6e9, 1.8e9), rnd.randint(1_600_000_000_000, 1_800_000_000_000),
                                       0, True, rnd.choice([1e300, 1e15, 1_700_000_000])])
        else:
            event[field] = rnd.choice(["alice", "", "$bob", 7])
    if event["audit_id"] is None:
        del event["audit_id"]
    return event


def device_event(n):
    event = {"id": f"dev-{n}", "type": "AP_CONFIGURED", "mac": "5c5b35abcdef", "site_id": rnd.choice(SITES),
             "audit_id": f"aud-{rnd.randint(0, 6)}"}
    if rnd.random() < 0.5:
        event["timestamp"] = rnd.randint(1_600_000_000, 1_800_000_000)
    return event


def scenario(index):
    state = new_state()
    steps = [mist_step(state)]
    if rnd.random() < 0.5:
        steps.append({"snapshot": "initial"})
    events, past = 0, []
    for _ in range(rnd.randint(4, 14)):
        r = rnd.random()
        if r < 0.45:
            batch = []
            for _ in range(rnd.randint(1, 3)):
                events += 1
                if past and rnd.random() < 0.5:
                    # The same action audited again after Mist changed: captures an object a second time.
                    batch.append({**rnd.choice(past), "id": f"evt-{events}"})
                else:
                    batch.append(audit_event(state, events))
                past.append(batch[-1])
            topic = "audits"
            if rnd.random() < 0.15:
                topic, batch = "device-events", [device_event(events)]
            steps.append({"deliver": {"topic": topic, "events": batch}})
        elif r < 0.55:
            # Only a site's or a device's descriptive metadata changes, and its audit arrives: excluded from impact
            # validation, unless the object had not been captured before.
            scope, key, noun = rnd.choice([("org", "sites", "Site"), ("site", "devices", "Device")])
            site = rnd.choice(SITES) if scope == "site" else None
            objects = [o for o in state[(scope, key, site)] if o.get("id")]
            if not objects:
                continue
            target = rnd.choice(objects)
            for field in rnd.sample(["name", "notes"] + (["address"] if key == "sites" else []), rnd.randint(1, 2)):
                target[field] = rnd.choice(NAMES) + "m"
            steps.append(mist_step(state, clean=True))
            events += 1
            event = {"id": f"evt-{events}", "audit_id": f"aud-{rnd.randint(0, 6)}", ID_FIELD[key]: target["id"],
                     "site_id": site or target["id"], "message": f'Update {noun} "{target.get("name", "")}"'}
            steps.append({"deliver": {"topic": "audits", "events": [event]}})
            past.append(event)
        elif r < 0.78:
            evolve(state)
            steps.append(mist_step(state))
        elif r < 0.85:
            steps.append({"reprocess": True})
        elif r < 0.9:
            steps.append({"rewrite_hashes": rnd.choice(["legacy", "older_policy", "legacy_older_policy", "unknown"])})
            if rnd.random() < 0.7:
                steps.append({"hash_backfill": True})
        elif r < 0.93:
            steps.append({"snapshot": rnd.choice(["manual", "reconciliation"])})
        elif r < 0.96:
            # Groups as older releases left them: never projected, or projected under the first impact policy.
            # One choice per group, in audit order, repeating.
            steps.append({"legacy_groups": [rnd.choice(["unprojected", "policy_1", "keep"]) for _ in range(5)]})
            if rnd.random() < 0.6:
                steps.append({"backfill": True})
        elif r < 0.985:
            steps.append({"backfill": True})
        else:
            # A snapshot whose worker was lost (7 hours: released) or that is still running (1 hour: refuses).
            steps.append({"stale_manifest": rnd.choice([7, 1])})
    return {"index": index, "legacy_token": rnd.random() < 0.3, "steps": steps}


class FakeMist:
    def __init__(self):
        self.routes, self.calls, self.log = {}, {}, []

    def load(self, routes):
        self.routes, self.calls = routes, {}

    def handle(self, request):
        params = [(k, v) for k, v in request.url.params.multi_items()]
        key = request.url.path + "?" + "&".join(f"{k}={v}" for k, v in params if k not in ("limit", "page"))
        page = int(dict(params).get("page", "1"))
        self.log.append({"path": request.url.path, "query": request.url.query.decode(),
                         "authorized": request.headers.get("authorization") == f"Token {TOKEN}"})
        spec = self.routes.get(key)
        if spec is None:
            return httpx.Response(404, text="{}")
        count = self.calls.get((key, page), 0)
        self.calls[(key, page)] = count + 1
        if count < len(spec["fail_first"]):
            failure = spec["fail_first"][count]
            return httpx.Response(failure["status"], headers=failure["headers"], text="")
        if page - 1 < len(spec["pages"]):
            answer = spec["pages"][page - 1]
            return httpx.Response(answer["status"], headers=answer["headers"], content=answer["body"].encode())
        return httpx.Response(200, text="[]")


async def run(spec, db, fake):
    for model in document_models():
        await model.get_pymongo_collection().delete_many({})
    token = (vault.encrypt_for_context(TOKEN, context="service-token") if spec["legacy_token"]
             else vault.encrypt(TOKEN))
    organization = Organization(
        mist_org_id=ORG, name="Capture", status=OrganizationStatus.VERIFIED, encrypted_service_token=token,
        service_token_last_four=TOKEN[-4:], encrypted_webhook_secret=vault.encrypt_for_context(
            SECRET, context=f"webhook-signature:{ORG}"), webhook_secret_last_four=SECRET[-4:])
    await organization.insert()
    fake.log = []
    processor = webhook_processing.WebhookProcessingService(vault)
    receipts, backfilled, hashes_migrated, clock = [], [], [], None
    for step in spec["steps"]:
        if "routes" in step:
            fake.load(step["routes"])
        elif "deliver" in step:
            body = json.dumps(step["deliver"]).encode()
            step["body_b64"] = base64.b64encode(body).decode()
            signature = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
            result = await WebhookIngestionService(vault).ingest(
                organization.id, body=body, signature=signature, signature_version=SignatureVersion.V2,
                source_ip="10.0.0.1")
            clock = await distinct_clock(result.receipt_ids, receipts, clock)
            for receipt_id in result.receipt_ids:
                receipts.append(receipt_id)
                await process(processor, receipt_id)
        elif "reprocess" in step:
            for receipt_id in receipts:
                await process(processor, receipt_id)
        elif "snapshot" in step:
            try:
                await SnapshotService(vault).run(organization.id, kind=SnapshotKind(step["snapshot"]))
            except Exception:  # noqa: BLE001, S110
                pass  # recorded on the manifest
        elif "stale_manifest" in step:
            from datetime import UTC, datetime, timedelta  # noqa: PLC0415

            then = datetime.now(UTC) - timedelta(hours=step["stale_manifest"])
            with contextlib.suppress(DuplicateKeyError):  # one is already active
                await SnapshotManifest(organization_id=organization.id, kind=SnapshotKind.MANUAL,
                                       status=SnapshotStatus.RUNNING, started_at=then, created_at=then,
                                       updated_at=then).insert()
        elif "legacy_groups" in step:
            await legacy_groups(step["legacy_groups"])
        elif "hash_backfill" in step:
            hashes_migrated.append(await hash_tasks._backfill_configuration_hashes())
        elif "backfill" in step:
            backfilled.append(await change_group_tasks._backfill_change_group_projections())
        else:
            await rewrite_hashes(step["rewrite_hashes"])
    return {**await dump(fake.log), "backfilled": backfilled, "hashes_migrated": hashes_migrated}


async def distinct_clock(receipt_ids, seen, last):
    """Give each new receipt a creation time at least a millisecond after the previous one.

    Change groups default to their receipt's time, and competing changes are counted over a window that includes its
    start, so receipts created in the same millisecond in one run but not the other would count differently.
    """
    from datetime import timedelta  # noqa: PLC0415

    collection = WebhookReceipt.get_pymongo_collection()
    for receipt_id in receipt_ids:
        if receipt_id in seen:
            continue
        created = (await collection.find_one({"_id": receipt_id}))["created_at"]
        if last is not None and created <= last:
            created = last + timedelta(milliseconds=1)
            await collection.update_one({"_id": receipt_id}, {"$set": {"created_at": created}})
        last = created
    return last


async def process(processor, receipt_id):
    try:
        await processor.process(receipt_id)
    except Exception:  # noqa: BLE001
        pass  # recorded on the receipt


PROJECTION_FIELDS = ["changed_objects", "affected_devices", "monitoring_session_ids", "impact_severity",
                     "recovery_state", "baseline_confidence", "deterministic_assessment", "evidence",
                     "degraded_metrics", "summary", "projection_updated_at", "projection_revision",
                     "impact_policy_version"]


async def legacy_groups(choices):
    """Strip projections the way releases before them stored groups, or mark them projected under policy 1."""
    collection = AuditChangeGroup.get_pymongo_collection()
    groups = await collection.find({}, {"_id": 1}).sort("audit_id", 1).to_list()
    for index, group in enumerate(groups):
        choice = choices[index % len(choices)]
        if choice == "unprojected":
            await collection.update_one({"_id": group["_id"]}, {"$unset": dict.fromkeys(PROJECTION_FIELDS, "")})
        elif choice == "policy_1":
            await collection.update_one({"_id": group["_id"]}, {"$set": {"impact_policy_version": 1}})


async def rewrite_hashes(kind):
    """Give every live object's newest version the digest an older release wrote for it, or one nothing reproduces."""
    for logical in await LogicalObject.find(LogicalObject.is_deleted == False).to_list():  # noqa: E712
        version = await ObjectVersion.find(ObjectVersion.logical_object_id == logical.id).sort(
            "-version").first_or_none()
        definition = get_definition(logical.scope, logical.object_type)
        plain = reveal_configuration(version.configuration, vault)
        if kind == "legacy":
            digest = legacy_configuration_hash(plain, ignored_fields=definition.ignored_fields)
        elif kind == "legacy_older_policy":
            digest = legacy_configuration_hash(plain, ignored_fields=DEFAULT_IGNORED_FIELDS)
        elif kind == "unknown":
            digest = legacy_configuration_hash({**plain, "unseen": True}, ignored_fields=definition.ignored_fields)
        else:
            digest = configuration_hash(plain, ignored_fields=DEFAULT_IGNORED_FIELDS)
        await ObjectVersion.get_pymongo_collection().update_one(
            {"_id": version.id}, {"$set": {"configuration_hash": digest}})


def ms(value):
    return None if value is None else round(value.timestamp() * 1000)


def raw_group(group, receipt_label, logical_label, version_label, created):
    """A stored change group as it is in MongoDB, every field present, identifiers as labels and clocks by presence."""
    out = {"fields": sorted(group)}
    for key, value in group.items():
        if key in ("_id", "organization_id", "created_at", "updated_at"):
            continue
        if key == "projection_updated_at":
            value = value is not None
        elif key == "occurred_at":
            value = ("receipt" if ms(value) in created else "group" if ms(value) == ms(group["created_at"])
                     else ms(value))
        elif key == "receipt_ids":
            value = sorted(receipt_label[r] for r in value)
        elif key == "changed_objects":
            value = [{**ref, "logical_object_id": logical_label[ref["logical_object_id"]],
                      "before_version_id": version_label.get(ref["before_version_id"]),
                      "after_version_id": version_label.get(ref["after_version_id"])} for ref in value]
        out[key] = value
    return out


async def dump(log):
    receipts = await WebhookReceipt.find_all().sort("created_at", "_id").to_list()
    receipt_label = {r.id: f"R{i}" for i, r in enumerate(receipts)}
    created = {ms(r.created_at) for r in receipts}
    logicals = sorted(await LogicalObject.find_all().to_list(), key=lambda l: (l.scope, l.object_type, l.source_key))
    logical_label = {l.id: f"L{i}" for i, l in enumerate(logicals)}
    incarnations = sorted(await ObjectIncarnation.find_all().to_list(),
                          key=lambda i: (logical_label[i.logical_object_id], i.ordinal))
    incarnation_label = {inc.id: f"I{i}" for i, inc in enumerate(incarnations)}
    versions = sorted(await ObjectVersion.find_all().to_list(),
                      key=lambda v: (logical_label[v.logical_object_id], v.version))
    version_label = {v.id: f"{logical_label[v.logical_object_id]}@{v.version}" for v in versions}
    raw_groups = await AuditChangeGroup.get_pymongo_collection().find({}).sort("audit_id", 1).to_list()
    manifests = await SnapshotManifest.find_all().sort("created_at", "_id").to_list()
    manifest_label = {m.id: f"M{i}" for i, m in enumerate(manifests)}
    organization = await Organization.find_one()
    token_current = True
    try:
        vault.decrypt_for_context(organization.encrypted_service_token, context="mist-api-credential")
    except Exception:  # noqa: BLE001
        token_current = False

    def protected_paths(value, path=""):
        if isinstance(value, dict):
            if "$encrypted" in value:
                return [path]
            return [p for k, v in value.items() for p in protected_paths(v, f"{path}.{k}" if path else k)]
        if isinstance(value, list):
            return [p for i, v in enumerate(value) for p in protected_paths(v, f"{path}.{i}")]
        return []

    return {
        "token_current": token_current,
        "initial_snapshot": organization.initial_snapshot_completed_at is not None,
        "manifests": [{"kind": m.kind.value, "status": m.status.value, "active": m.active,
                       "started": m.started_at is not None, "completed": m.completed_at is not None,
                       "discovered_objects": m.discovered_objects, "created_versions": m.created_versions,
                       "unchanged_objects": m.unchanged_objects, "deleted_objects": m.deleted_objects,
                       "errors": [e.model_dump(mode="json") for e in m.errors]} for m in manifests],
        "requests": log,
        "receipts": [{"label": receipt_label[r.id], "topic": r.topic, "event_id": r.event_id, "audit_id": r.audit_id,
                      "status": r.status.value, "processing_attempts": r.processing_attempts,
                      "processing_error": r.processing_error, "processed": r.processed_at is not None}
                     for r in receipts],
        "logical_objects": [{"scope": l.scope, "object_type": l.object_type, "source_key": l.source_key,
                             "current_mist_id": l.current_mist_id, "site_mist_id": l.site_mist_id, "name": l.name,
                             "is_deleted": l.is_deleted, "current_version": l.current_version} for l in logicals],
        "incarnations": [{"logical": logical_label[i.logical_object_id], "mist_object_id": i.mist_object_id,
                          "site_mist_id": i.site_mist_id, "ordinal": i.ordinal, "ended": i.ended_at is not None}
                         for i in incarnations],
        "versions": [{"logical": logical_label[v.logical_object_id], "incarnation": incarnation_label.get(
                          v.incarnation_id), "version": v.version, "event": v.event.value,
                      "configuration": reveal_configuration(v.configuration, vault),
                      "protected_paths": sorted(protected_paths(v.configuration)),
                      "configuration_hash": v.configuration_hash, "changed_fields": v.changed_fields,
                      "references": [r.model_dump(mode="json") for r in v.references], "is_deleted": v.is_deleted,
                      "actor": v.actor, "audit_id": v.audit_id, "snapshot": manifest_label.get(v.snapshot_id)}
                     for v in versions],
        "change_groups": [raw_group(g, receipt_label, logical_label, version_label, created) for g in raw_groups],
    }


async def sweep_cases(count):
    """The retry sweep over generated receipt states, at a fixed time: what it claims, and what it leaves."""
    from datetime import UTC, datetime, timedelta  # noqa: PLC0415

    from bson import ObjectId  # noqa: PLC0415

    now = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)
    collection = WebhookReceipt.get_pymongo_collection()
    cases = []
    for _ in range(count):
        await collection.delete_many({})
        receipts = []
        for n in range(rnd.randint(0, 30)):
            created = now - timedelta(minutes=rnd.choice([0, 1, 30, 600, 1439, 1440, 1441, 3000]))
            updated = now - timedelta(minutes=rnd.choice([0, 4, 5, 6, 9, 10, 11, 20, 29, 30, 31, 39, 40, 41, 80, 200]),
                                      milliseconds=rnd.choice([0, 0, 1, -1]))
            receipts.append({"_id": ObjectId(), "topic": "audits", "event_id": f"e{n}", "payload_hash": "h",
                             "status": rnd.choice(["received", "queued", "processing", "processed",
                                                                       "failed", "failed"]),
                             "processing_attempts": rnd.randint(0, 6), "created_at": created, "updated_at": updated})
        if receipts:
            await collection.insert_many(receipts)
        limit = rnd.choice([1, 3, 100])
        claimed = await webhook_processing.claim_retryable_receipts(now=now, limit=limit)
        after = await collection.find({}, {"status": 1, "updated_at": 1}).sort("_id", 1).to_list()
        cases.append({
            "now": ms(now), "limit": limit,
            "receipts": [{**r, "_id": str(r["_id"]), "created_at": ms(r["created_at"]), "updated_at": ms(r["updated_at"])}
                         for r in receipts],
            "claimed": [str(c) for c in claimed],
            "after": [{"_id": str(a["_id"]), "status": a["status"], "updated_at": ms(a["updated_at"])} for a in after],
        })
    return cases


async def main(out):
    client = AsyncMongoClient(os.environ.get("MONGODB_URL", "mongodb://localhost:27017"), tz_aware=True)
    name = f"guardian_capture_py_{os.getpid()}"
    await client.drop_database(name)
    await init_beanie(database=client[name], document_models=document_models())

    fake = FakeMist()

    class FakeMistClient(httpx.AsyncClient):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, transport=httpx.MockTransport(fake.handle), **kwargs)

    mist_config.httpx.AsyncClient = FakeMistClient
    mist_config.asyncio = type("asyncio", (), {"sleep": staticmethod(AsyncMock())})
    # Not ported yet: compared once it is.
    MonitoringEventService.handle = AsyncMock(return_value=None)

    class SharedDatabase:
        """The backfill task connects on its own; here it uses the connection already open."""

        def __init__(self, _settings):
            pass

        async def connect(self):
            pass

        async def close(self):
            pass

    change_group_tasks.DatabaseManager = SharedDatabase
    hash_tasks.DatabaseManager = SharedDatabase

    rows = []
    try:
        for index in range(int(os.environ.get("CAPTURE_SCENARIOS", "60"))):
            spec = scenario(index)
            expected = await run(spec, client[name], fake)
            rows.append({**spec, "expected": expected})
        sweeps = await sweep_cases(int(os.environ.get("SWEEP_CASES", "40")))
    finally:
        await client.drop_database(name)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "capture.jsonl", "w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=True, sort_keys=True) + "\n")
    with open(out / "retry_sweep.jsonl", "w", encoding="utf-8") as handle:
        for case in sweeps:
            handle.write(json.dumps(case, sort_keys=True) + "\n")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
