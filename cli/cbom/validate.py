"""Validate a CycloneDX 1.7 CBOM against the official JSON schema (vendored in schema/).

    python3 cli/cbom/validate.py BOM.json [BOM.json ...]

Exit 0 when every file is valid, 1 when one is not (errors on stderr), 2 on usage errors.
Besides the schema it checks what JSON Schema cannot: specVersion is 1.7, bom-refs are unique,
and every ref used (dependencies, related assets, cipher suites) names a bom-ref in the file.
The vendored schema files are checked against their SHA-256 (schema/README.md) before use, and
$refs resolve only to those local files (no network).

Needs: jsonschema >= 4.18 (referencing), rfc3339-validator (date-time format checks); both are in
usecases/uc8-migration/requirements.txt.
"""

import hashlib
import json
import pathlib
import sys

SCHEMA_DIR = pathlib.Path(__file__).resolve().parent / "schema"
PINNED = {
    "bom-1.7.schema.json": "df472ef4aaf593904c479293723a1a5c191d6672715c93b3c0b5c318f3914221",
    "cryptography-defs.schema.json": "018ea7f78b5208ec647cfd10f669cc9c26aba6aceb79c4da7f9c0ef4c99b60de",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
    "spdx.schema.json": "54a6288292bc6c90b0d3952f5f939f17436fa76704ffe68a46e5b78539c7cc1b",
}
ROOT_ID = "http://cyclonedx.org/schema/bom-1.7.schema.json"


def load_validator():
    from jsonschema import Draft7Validator
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT7

    resources = []
    for name, want in PINNED.items():
        raw = (SCHEMA_DIR / name).read_bytes()
        got = hashlib.sha256(raw).hexdigest()
        if got != want:
            raise SystemExit(f"validate.py: {name} sha256 {got} != pinned {want}")
        doc = json.loads(raw)
        resources.append((doc.get("$id", "http://cyclonedx.org/schema/" + name), Resource.from_contents(doc, default_specification=DRAFT7)))
    registry = Registry().with_resources(resources)
    schema = registry.contents(ROOT_ID)
    Draft7Validator.check_schema(schema)
    return Draft7Validator(schema, registry=registry, format_checker=Draft7Validator.FORMAT_CHECKER)


def walk_refs(node, out):
    """Collect every value that refers to a bom-ref."""
    if isinstance(node, dict):
        for k, v in node.items():
            if k in ("ref",) and isinstance(v, str):
                out.append(v)
            elif k in ("dependsOn", "provides", "algorithms") and isinstance(v, list):
                out.extend(x for x in v if isinstance(x, str))
            else:
                walk_refs(v, out)
    elif isinstance(node, list):
        for x in node:
            walk_refs(x, out)


def collect_bom_refs(node, out):
    if isinstance(node, dict):
        r = node.get("bom-ref")
        if isinstance(r, str):
            out.append(r)
        for v in node.values():
            collect_bom_refs(v, out)
    elif isinstance(node, list):
        for x in node:
            collect_bom_refs(x, out)


def check(validator, bom):
    errors = [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}" for e in validator.iter_errors(bom)]
    if isinstance(bom, dict):
        if bom.get("specVersion") != "1.7":
            errors.append(f"specVersion is {bom.get('specVersion')!r}, want '1.7'")
        refs = []
        collect_bom_refs(bom, refs)
        dupes = sorted({r for r in refs if refs.count(r) > 1})
        if dupes:
            errors.append(f"duplicate bom-refs: {dupes}")
        used = []
        walk_refs(bom.get("components", []), used)
        walk_refs(bom.get("dependencies", []), used)
        missing = sorted(set(used) - set(refs))
        if missing:
            errors.append(f"refs to unknown bom-refs: {missing}")
    return errors


def main(argv):
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    validator = load_validator()
    bad = 0
    for path in argv:
        try:
            bom = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            print(f"{path}: cannot read: {e}", file=sys.stderr)
            bad += 1
            continue
        errors = check(validator, bom)
        if errors:
            bad += 1
            for e in errors[:50]:
                print(f"{path}: {e}", file=sys.stderr)
        else:
            n = len(bom.get("components", []))
            print(f"{path}: valid CycloneDX 1.7 ({n} components)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
