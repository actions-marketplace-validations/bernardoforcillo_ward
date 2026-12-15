#!/usr/bin/env python3
"""Validate Ward's exported documents against the official JSON schemas.

Usage: validate-schemas.py EXPORT_DIR [SCHEMA_CACHE_DIR]

EXPORT_DIR is produced by `WARD_SCHEMA_EXPORT_DIR=... cargo test -p ward-core --test schema_export`.
Schemas are downloaded once into SCHEMA_CACHE_DIR (default: ./.schema-cache).
Requires: pip install jsonschema referencing
"""
import json
import sys
import urllib.request
from pathlib import Path

from jsonschema import validators
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

CDX = "https://raw.githubusercontent.com/CycloneDX/specification/master/schema/"
SCHEMAS = {
    "bom-1.6.schema.json": CDX + "bom-1.6.schema.json",
    "bom-1.7.schema.json": CDX + "bom-1.7.schema.json",
    "spdx.schema.json": CDX + "spdx.schema.json",
    "jsf-0.82.schema.json": CDX + "jsf-0.82.schema.json",
    "cryptography-defs.schema.json": CDX + "cryptography-defs.schema.json",
    "spdx3.schema.json": "https://spdx.org/schema/3.0.1/spdx-json-schema.json",
    "csaf.schema.json": "https://docs.oasis-open.org/csaf/csaf/v2.0/csaf_json_schema.json",
}
# (document, schema)
CHECKS = [
    ("sbom.cdx.json", "bom-1.6.schema.json"),
    ("vex.cdx.json", "bom-1.6.schema.json"),
    ("sbom.cdx17.json", "bom-1.7.schema.json"),
    ("vex.cdx17.json", "bom-1.7.schema.json"),
    ("sbom.spdx3.json", "spdx3.schema.json"),
    ("vex.csaf.json", "csaf.schema.json"),
]


def fetch(cache: Path, name: str) -> dict:
    path = cache / name
    if not path.exists():
        last = None
        for _ in range(3):
            try:
                with urllib.request.urlopen(SCHEMAS[name], timeout=60) as r:
                    path.write_bytes(r.read())
                break
            except OSError as e:  # retry transient network failures
                last = e
        else:
            sys.exit(f"cannot download {SCHEMAS[name]}: {last}")
    return json.loads(path.read_text())


def main() -> int:
    export = Path(sys.argv[1])
    cache = Path(sys.argv[2] if len(sys.argv) > 2 else ".schema-cache")
    cache.mkdir(parents=True, exist_ok=True)
    docs = {n: fetch(cache, n) for n in SCHEMAS}
    registry = Registry()
    for schema in docs.values():
        if "$id" in schema:
            registry = registry.with_resource(
                schema["$id"],
                Resource.from_contents(schema, default_specification=DRAFT202012),
            )
    failed = False
    for doc_name, schema_name in CHECKS:
        schema = docs[schema_name]
        cls = validators.validator_for(schema, default=validators.Draft202012Validator)
        errors = sorted(
            cls(schema, registry=registry).iter_errors(
                json.loads((export / doc_name).read_text())
            ),
            key=lambda e: list(e.path),
        )
        print(f"{doc_name:20} vs {schema_name:24} {len(errors)} error(s)")
        for e in errors[:10]:
            print(f"    {'/'.join(map(str, e.path)) or '<root>'}: {e.message[:200]}")
        failed |= bool(errors)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
