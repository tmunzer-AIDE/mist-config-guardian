"""Export the Python object registry to the JSON file the Rust core embeds.

Run from backend-rs/ with the Python backend's environment:

    uv run --project ../backend python tools/export_registry.py > crates/guardian-core/data/registry.json

CI runs it again and fails when the file differs, so the two registries cannot drift while both backends exist.
"""

import dataclasses
import json
import sys

from mist_config_guardian_backend.snapshots.registry import ORG_OBJECTS, SITE_OBJECTS


def export(definition):
    data = dataclasses.asdict(definition)
    for key, value in data.items():
        if isinstance(value, frozenset):
            data[key] = sorted(value)
        elif isinstance(value, tuple):
            data[key] = [list(item) if isinstance(item, tuple) else item for item in value]
    data["family"] = None if definition.family is None else str(definition.family)
    return data


json.dump([export(d) for d in (*ORG_OBJECTS, *SITE_OBJECTS)], sys.stdout, indent=1, sort_keys=True)
sys.stdout.write("\n")
