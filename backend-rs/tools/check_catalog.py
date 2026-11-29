"""Check the relationship catalog against the public Mist OpenAPI specification.

Usage: python tools/check_catalog.py mist.openapi.json

Every link path must lead, in each schema its object type maps to, to a string or a list of strings: an id field
that exists. The specification is published at github.com/Mist-Automation-Programmability/mist_openapi.
"""

import json
import sys
from pathlib import Path

CATALOG = Path(__file__).resolve().parent.parent / "crates/guardian-core/data/relationships.json"


def resolve(schemas: dict, node: dict, seen: int = 0) -> list[dict]:
    """The concrete schemas a node stands for, through $ref and the allOf/oneOf/anyOf alternatives."""
    if seen > 40:
        return []
    if "$ref" in node:
        return resolve(schemas, schemas[node["$ref"].rsplit("/", 1)[-1]], seen + 1)
    for key in ("allOf", "oneOf", "anyOf"):
        if key in node:
            return [found for part in node[key] for found in resolve(schemas, part, seen + 1)]
    return [node]


def step(schemas: dict, nodes: list[dict], piece: str) -> list[dict]:
    found = []
    for node in nodes:
        if piece == "*":
            extra = node.get("additionalProperties")
            if isinstance(extra, dict):
                found += resolve(schemas, extra)
            for pattern in (node.get("patternProperties") or {}).values():
                found += resolve(schemas, pattern)
        elif piece == "[]":
            if "items" in node:
                found += resolve(schemas, node["items"])
        elif piece in (node.get("properties") or {}):
            found += resolve(schemas, node["properties"][piece])
    return found


def pieces(path: str) -> list[str]:
    out = []
    for part in path.split("."):
        name, _, rest = part.partition("[]")
        out.append(name)
        if _:
            out.append("[]")
    return out


def is_id(node: dict) -> bool:
    return node.get("type") == "string" or (node.get("type") == "array" and node.get("items", {}).get("type") == "string")


def main(spec: str) -> int:
    schemas = json.loads(Path(spec).read_text())["components"]["schemas"]
    catalog = json.loads(CATALOG.read_text())
    failures = 0
    for entry in catalog["links"] + catalog["uncovered"]:
        for source in entry["from"]:
            # A type read through several schemas (an AP, a switch or a gateway) needs the field in one of them.
            found = []
            for name in catalog["schemas"][source]:
                nodes = resolve(schemas, schemas[name])
                for piece in pieces(entry["path"]):
                    nodes = step(schemas, nodes, piece)
                found += [node for node in nodes if is_id(node)]
            if not found:
                failures += 1
                print(f"missing: {source} {entry['path']}")
    print("catalog checked:", "ok" if not failures else f"{failures} missing")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
