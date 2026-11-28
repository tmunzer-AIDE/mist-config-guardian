"""Write a fixture database with the Python backend's own models, for the Rust gate tool to check.

Every one of the 24 document models is written through Beanie, as the application writes it: once with every
optional field populated, once with only the required fields, and a few older-looking documents with defaulted
fields missing. Encrypted fields hold real ciphertext under the right context, stored configurations hold protected
secrets, and every configuration hash is computed by the Python code, so the gate's decryption and hash checks have
something real to verify.

    MONGODB_URL=mongodb://localhost:27017 CREDENTIAL_ENCRYPTION_KEY=fixture-key-not-a-secret \
        uv run --project ../backend python tools/seed_python_fixtures.py guardian_fixtures
"""

import asyncio
import enum
import hashlib
import itertools
import json
import os
import random
import sys
import types
import typing
import uuid
from datetime import UTC, datetime, timedelta

os.environ.setdefault("CREDENTIAL_ENCRYPTION_KEY", "fixture-key-not-a-secret")

from beanie import Document, PydanticObjectId, init_beanie  # noqa: E402
from pydantic import BaseModel  # noqa: E402
from pymongo import AsyncMongoClient  # noqa: E402

from mist_config_guardian_backend.config import get_settings  # noqa: E402
from mist_config_guardian_backend.models import (  # noqa: E402
    ApplicationConfiguration,
    LogicalObject,
    ObjectVersion,
    Organization,
    PendingTotpEnrollment,
    RestoreOperation,
    User,
    WebhookReceipt,
    document_models,
)
from mist_config_guardian_backend.security.credentials import CredentialVault  # noqa: E402
from mist_config_guardian_backend.snapshots.canonical import configuration_hash, legacy_configuration_hash  # noqa: E402
from mist_config_guardian_backend.snapshots.registry import ORG_OBJECTS, SITE_OBJECTS  # noqa: E402
from mist_config_guardian_backend.snapshots.secrets import protect_configuration  # noqa: E402
from mist_config_guardian_backend.webhooks.deployment import normalize_deployment  # noqa: E402

rnd = random.Random(7)
COUNTER = itertools.count(1)
vault = CredentialVault(get_settings())
NOW = datetime.now(UTC)
JSON_LEAVES = [0, 1, -7, 2**40, 1.5, 0.1, 1e-7, True, False, None, "text", "é😀", ""]


def json_value(depth=0):
    r = rnd.random()
    if depth > 2 or r < 0.5:
        return rnd.choice(JSON_LEAVES)
    if r < 0.75:
        return [json_value(depth + 1) for _ in range(rnd.randint(0, 3))]
    return {f"k{i}": json_value(depth + 1) for i in range(rnd.randint(0, 3))}


def unwrap(tp):
    while typing.get_origin(tp) is typing.Annotated:
        tp = typing.get_args(tp)[0]
    return tp


def gen(tp, full):
    tp = unwrap(tp)
    origin, args = typing.get_origin(tp), typing.get_args(tp)
    if origin in (typing.Union, types.UnionType):
        options = [a for a in args if a is not type(None)]
        if not full and len(options) < len(args):
            return None
        return gen(options[0], full)
    if tp is type(None):
        return None
    if origin is typing.Literal:
        return rnd.choice(args)
    if isinstance(tp, type) and issubclass(tp, enum.Enum):
        return rnd.choice(list(tp))
    if tp is PydanticObjectId:
        return PydanticObjectId()
    if tp is uuid.UUID:
        return uuid.uuid4()
    if tp is bool:
        return rnd.random() < 0.5
    if tp is int:
        return rnd.choice([0, 1, 2, 7, 40, 3_000_000_000])
    if tp is float:
        return rnd.choice([0.0, 1.0, 2.5, 0.1, 99.75, 1e-9, 12345.678])
    if tp is str or getattr(tp, "__name__", "") in ("EmailStr", "NameEmail"):
        return f"{rnd.choice(['alpha', 'beta', 'é😀', 'x' * 12])}-{next(COUNTER)}"
    if isinstance(tp, type) and issubclass(tp, datetime) or getattr(tp, "__name__", "") == "AwareDatetime":
        return NOW - timedelta(seconds=rnd.randint(0, 10_000_000), microseconds=rnd.randint(0, 999_999))
    if origin in (list, tuple, set, frozenset):
        item = args[0] if args else typing.Any
        return [gen(item, full) for _ in range(rnd.randint(1, 3) if full else 0)]
    if origin is dict:
        return {f"key{i}": gen(args[1], full) for i in range(rnd.randint(1, 3) if full else 0)}
    if isinstance(tp, type) and issubclass(tp, BaseModel):
        return build(tp, full)
    return json_value()


TTL_FIELDS = {"expires_at", "retained_until"}


def build(model, full, **overrides):
    values = {}
    for name, field in model.model_fields.items():
        if name in ("id", "revision_id") and issubclass(model, Document):
            continue
        if name in overrides:
            values[name] = overrides[name]
        elif name in TTL_FIELDS and (field.is_required() or full):
            # A past instant would let MongoDB's TTL monitor delete the fixture before the gate reads it.
            values[name] = NOW + timedelta(days=30, microseconds=rnd.randint(0, 999_999))
        elif field.is_required() or full:
            values[name] = gen(field.annotation, full)
        else:
            values[name] = field.get_default(call_default_factory=True)
    return model.model_construct(**values)


def plain_configuration(definition):
    config = {"id": str(uuid.uuid4()), "name": f"{definition.key}-{rnd.randint(1, 999)}", "enabled": rnd.random() < 0.5,
              "vlan_id": rnd.randint(1, 4094), "ratio": rnd.choice([0.1, 1.0, 1e-5, 2.5e16]),
              "modified_time": rnd.randint(1_600_000_000, 1_800_000_000), "created_time": 1_600_000_000,
              "nested": {"list": [1, "two", {"three": 3.0}], "unicode": "é😀\x7f"}}
    for field in list(definition.sensitive_fields)[: rnd.randint(1, 3)]:
        config[field] = f"secret-{rnd.randint(1, 10_000)}"
    config["radius"] = [{"host": "10.0.0.1", "secret": "radius-secret"}, {"host": "10.0.0.2", "secret": ""}]
    for field in definition.read_only_fields:
        config[field] = "https://example.com/generated"
    return config


async def main(db_name):
    client = AsyncMongoClient(os.environ.get("MONGODB_URL", "mongodb://localhost:27017"), tz_aware=True)
    await client.drop_database(db_name)
    db = client[db_name]
    await init_beanie(database=db, document_models=document_models())

    organizations = []
    for full in (True, False) * 3:
        mist_org_id = str(uuid.uuid4())
        org = build(Organization, full, mist_org_id=mist_org_id, service_token_last_four="abcd",
                    webhook_secret_last_four="wxyz" if full else None,
                    encrypted_service_token=vault.encrypt_for_context(f"token-{mist_org_id}",
                        context=rnd.choice(["mist-api-credential", "service-token"])),
                    encrypted_webhook_secret=vault.encrypt_for_context("hook-secret", context=f"webhook-signature:{mist_org_id}") if full else None)
        await org.insert()
        organizations.append(org)

    users = []
    for full in (True, False) * 5:
        user = build(User, full, email=f"user{len(users)}@example.com", totp=None)
        if full:
            user.totp = build(User.model_fields["totp"].annotation.__args__[0], True,
                              encrypted_secret=vault.encrypt_for_context("JBSWY3DPEHPK3PXP", context="totp-secret"))
        await user.insert()
        users.append(user)
    for user in users[:3]:
        await build(PendingTotpEnrollment, True, user_id=user.id,
                    encrypted_secret=vault.encrypt_for_context("PENDINGSECRET234", context="totp-secret")).insert()

    await build(ApplicationConfiguration, True, key="global",
                encrypted_impact_ai_api_key=vault.encrypt_for_context("sk-test", context=rnd.choice(["ai-provider-key", "impact-ai-api-key"])),
                encrypted_smtp_password=vault.encrypt_for_context("smtp-pass", context="smtp-password")).insert()

    definitions = (*ORG_OBJECTS, *SITE_OBJECTS)
    for i in range(300):
        definition = definitions[i % len(definitions)]
        org = organizations[i % len(organizations)]
        logical = build(LogicalObject, i % 2 == 0, organization_id=org.id, scope=definition.scope, object_type=definition.key,
                        source_key=f"src-{i}", current_version=2)
        await logical.insert()
        for version in (1, 2):
            config = plain_configuration(definition)
            legacy = version == 1 and i % 3 == 0
            digest = (legacy_configuration_hash if legacy else configuration_hash)(config, ignored_fields=definition.ignored_fields)
            await build(ObjectVersion, i % 2 == 0, organization_id=org.id, logical_object_id=logical.id, version=version,
                        configuration=protect_configuration(config, vault, sensitive_fields=definition.sensitive_fields),
                        configuration_hash=digest).insert()

    for i in range(60):
        org = organizations[i % len(organizations)]
        topic = rnd.choice(["audits", "device-events", "alarms"])
        event = {"org_id": org.mist_org_id, "id": str(uuid.uuid4()), "type": rnd.choice(["AP_CONFIGURED", "SW_CONFIG_FAILED", "x"]),
                 "mac": "aabbccddeeff", "site_id": str(uuid.uuid4()), "timestamp": 1_764_000_000 + i, "ratio": 0.1 * i,
                 "message": "é😀 \x7f", "nested": json_value()}
        serialized = json.dumps(event, sort_keys=True, separators=(",", ":"))
        # The fields ingestion derives from the event are derived the same way, so the gate can check them.
        await build(WebhookReceipt, i % 2 == 0, organization_id=org.id, topic=topic, event_id=event["id"],
                    audit_id=event["id"] if topic == "audits" else None, deployment_normalized=True,
                    payload_hash=hashlib.sha256(serialized.encode()).hexdigest(), signature_version="v2",
                    encrypted_payload=vault.encrypt_for_context(serialized, context=f"webhook-payload:{org.mist_org_id}"),
                    deployment=normalize_deployment(topic, event)).insert()

    for i in range(20):
        org = organizations[i % len(organizations)]
        operation = build(RestoreOperation, i % 2 == 0, organization_id=org.id)
        operation.id = PydanticObjectId()
        definition = definitions[i % len(definitions)]
        actions = []
        for order in range(2 if i % 2 == 0 else 0):
            action = gen(RestoreOperation.model_fields["actions"].annotation.__args__[0], True)
            action.order = order
            action.protected_configuration = protect_configuration(plain_configuration(definition), vault,
                                                                   sensitive_fields=definition.sensitive_fields)
            actions.append(action)
        operation.actions = actions
        if i % 2 == 0:
            operation.encrypted_delegated_credential = vault.encrypt_for_context("delegated-token", context=f"restore:{operation.id}")
        await operation.insert()

    skip = {Organization, User, PendingTotpEnrollment, ApplicationConfiguration, LogicalObject, ObjectVersion,
            WebhookReceipt, RestoreOperation}
    for model in document_models():
        if model in skip:
            continue
        for i in range(40):
            document = build(model, i % 2 == 0)
            if model.__name__ == "GuardianRun":
                document.id = PydanticObjectId()
            await document.insert()

    # Older-looking documents: defaulted fields that a previous release did not write yet.
    await db.audit_change_groups.update_many({}, {"$unset": {"projection_revision": "", "impact_policy_version": ""}})
    await db.organizations.update_one({}, {"$set": {"cloud_region": "europe"}})

    for name in sorted(await db.list_collection_names()):
        print(f"{name}: {await db[name].count_documents({})}")
    await client.close()


asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else "guardian_fixtures"))
