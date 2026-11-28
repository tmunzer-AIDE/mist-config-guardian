"""Read-only: recompute every stored configuration hash with the Python backend's own code, and say which field
policy reproduces it. Prints counts, object types and ObjectIds only, never configuration values or hashes.

    MONGODB_URL=... MONGODB_DB_NAME=... CREDENTIAL_ENCRYPTION_KEY=... \
        uv run --project ../backend python tools/diagnose_hashes.py
"""

import collections
import os

from pymongo import MongoClient

from mist_config_guardian_backend.config import get_settings
from mist_config_guardian_backend.security.credentials import CredentialVault
from mist_config_guardian_backend.snapshots.canonical import configuration_hash_matches
from mist_config_guardian_backend.snapshots.registry import DEFAULT_IGNORED_FIELDS, get_definition
from mist_config_guardian_backend.snapshots.secrets import reveal_configuration

settings = get_settings()
vault = CredentialVault(settings)
db = MongoClient(os.environ["MONGODB_URL"])[os.environ.get("MONGODB_DB_NAME", settings.mongodb_db_name)]
logical = {d["_id"]: (d["scope"], d["object_type"]) for d in db.logical_objects.find({}, {"scope": 1, "object_type": 1})}

totals = collections.Counter()
by_type = collections.defaultdict(collections.Counter)
examples = collections.defaultdict(list)
for version in db.object_versions.find({}, {"configuration": 1, "configuration_hash": 1, "event": 1, "logical_object_id": 1}):
    scope, object_type = logical.get(version["logical_object_id"], ("?", "?"))
    definition = get_definition(scope, object_type)
    current = frozenset() if definition is None else definition.ignored_fields
    plaintext = reveal_configuration(version["configuration"], vault)
    stored = version["configuration_hash"]
    policies = {"current": current, "defaults": DEFAULT_IGNORED_FIELDS, "none": frozenset()}
    for field in sorted(current - DEFAULT_IGNORED_FIELDS):
        policies[f"current-but-{field}"] = current - {field}
    matched = next((name for name, fields in policies.items() if configuration_hash_matches(stored, plaintext, ignored_fields=fields)), "nothing")
    totals["checked"] += 1
    totals[f"python matches with {matched}"] += 1
    if matched != "current":
        key = f"{scope}.{object_type} ({version['event']})"
        by_type[key][matched] += 1
        if len(examples[key]) < 2:
            examples[key].append(str(version["_id"]))

for name, count in sorted(totals.items()):
    print(f"{name:45} {count}")
print("\nVersions the current policy does not reproduce, by type and event:")
for key in sorted(by_type):
    print(f"  {key:40} {dict(by_type[key])}  e.g. {', '.join(examples[key])}")
