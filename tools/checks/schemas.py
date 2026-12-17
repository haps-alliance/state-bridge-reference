"""Schemas, the OpenAPI file, the examples and the fixtures are valid, and every signature verifies."""
from __future__ import annotations

import json
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from openapi_spec_validator import validate as validate_openapi
from referencing import Registry, Resource
from referencing.exceptions import Unresolvable
from referencing.jsonschema import DRAFT202012

from sbtools import codes
from sbtools.paths import vectors_dir
from sbtools.schemas import Schemas, schema_dir

from . import common, examples_content, signed

CHECK = "schemas"
EXAMPLE_REASONS = {"missing": "example-missing", "invalid": "example-invalid",
                   "signature": "example-signature", "mismatch": "example-mismatch"}
FIXTURE_REASONS = {k: "fixture-invalid" for k in EXAMPLE_REASONS}
FIXTURE_FOLDERS = {"authorizations": "sb-authorization+jwt", "lists": "sb-list+jwt", "compliance": "sb-compliance+jwt"}


def _line_of(path: Path, needle: str) -> int:
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if needle in line:
            return number
    return 1


def _walk(node, key=None):
    """Yield (key, value) for every entry of every mapping in a JSON-like tree."""
    if isinstance(node, dict):
        for k, v in node.items():
            yield k, v
            yield from _walk(v, k)
    elif isinstance(node, list):
        for v in node:
            yield from _walk(v, key)


def _schema_files(root: Path, findings: list[common.Finding]) -> bool:
    ok = True
    folder = schema_dir(root)
    for path in sorted(folder.rglob("*.json")):
        shown = common.rel(root, path)
        try:
            contents = json.loads(path.read_text(encoding="utf-8"))
            Draft202012Validator.check_schema(contents)
        except (ValueError, SchemaError) as e:
            findings.append(common.Finding(CHECK, "schema-invalid", shown, 1, (str(e).splitlines() or [type(e).__name__])[0][:200]))
            ok = False
    return ok


def _refs(root: Path, schemas: Schemas, findings: list[common.Finding]) -> None:
    for rel, contents in schemas.files.items():
        path = schemas.dir / rel
        resolver = schemas.registry.resolver(base_uri=path.as_uri())
        for key, value in _walk(contents):
            if key == "$ref" and isinstance(value, str):
                try:
                    resolver.lookup(value)
                except Unresolvable as e:
                    findings.append(common.Finding(
                        CHECK, "ref-unresolved", common.rel(root, path), _line_of(path, f'"$ref": "{value}"'),
                        f"{value} does not resolve ({type(e).__name__})"))


def _openapi(root: Path, schemas: Schemas, findings: list[common.Finding]) -> None:
    path = root / "spec" / "api" / "openapi.yaml"
    shown = common.rel(root, path) if path.exists() else "spec/api/openapi.yaml"
    if not path.is_file():
        findings.append(common.Finding(CHECK, "openapi-invalid", shown, 0, "the OpenAPI file does not exist"))
        return
    text = path.read_text(encoding="utf-8")
    try:
        spec = yaml.safe_load(text)
        validate_openapi(spec, base_uri=path.resolve().as_uri())
    except Exception as e:  # the validator raises several kinds
        findings.append(common.Finding(CHECK, "openapi-invalid", shown, 1, (str(e).splitlines() or [type(e).__name__])[0][:200]))
        return
    registry = schemas.registry.with_resource(
        path.resolve().as_uri(), Resource.from_contents(spec, default_specification=DRAFT202012))
    resolver = registry.resolver(base_uri=path.resolve().as_uri())
    for key, value in _walk(spec):
        if key == "$ref" and isinstance(value, str):
            try:
                resolver.lookup(value)
            except Unresolvable:
                findings.append(common.Finding(CHECK, "openapi-invalid", shown, _line_of(path, value), f"{value} does not resolve"))
        elif key in ("x-sb-header", "x-sb-claims") and isinstance(value, str):
            if not (path.parent / value).is_file():
                findings.append(common.Finding(CHECK, "openapi-invalid", shown, _line_of(path, value), f"{key} names a file that does not exist: {value}"))


def _examples(root: Path, schemas: Schemas, trust: signed.Trust, findings: list[common.Finding]) -> None:
    folder = root / "spec" / "examples"
    if not folder.is_dir():
        return
    jws_seen: set[Path] = set()
    for sub in sorted(p for p in folder.iterdir() if p.is_dir()):
        if sub.name == "problem-details":
            validator = schemas.validator("common/unsigned-problem.json")
            for path in sorted(sub.glob("*.json")):
                try:
                    body = json.loads(path.read_text(encoding="utf-8"))
                except ValueError as e:
                    findings.append(common.Finding(CHECK, "example-invalid", common.rel(root, path), 1, f"not JSON: {e}"))
                    continue
                for e in validator.iter_errors(body):
                    findings.append(common.Finding(CHECK, "example-invalid", common.rel(root, path), 1, e.message[:160]))
                for m in codes.violations("application/problem+json", body, v0=True):
                    findings.append(common.Finding(CHECK, "example-invalid", common.rel(root, path), 1, m))
            continue
        typ = sub.name + "+jwt"
        _pairs(root, schemas, trust, sub, typ, EXAMPLE_REASONS, findings)


def _pairs(root, schemas, trust, folder: Path, typ: str, reasons: dict, findings: list[common.Finding]) -> None:
    claims_files = sorted(folder.glob("*.claims.json"))
    for path in claims_files:
        findings += signed.check_pair(root, schemas, trust, typ, path, CHECK, reasons)
    have = {p.name.removesuffix(".claims.json") for p in claims_files}
    for path in sorted(folder.glob("*.jws")):
        if path.name.removesuffix(".jws") not in have:
            findings.append(common.Finding(CHECK, reasons["missing"], common.rel(root, path), 1, f"no {path.stem}.claims.json beside the JWS"))


def _fixtures(root: Path, schemas: Schemas, trust: signed.Trust, findings: list[common.Finding]) -> None:
    base = vectors_dir(root) / "fixtures"
    for name, typ in FIXTURE_FOLDERS.items():
        if (base / name).is_dir():
            _pairs(root, schemas, trust, base / name, typ, FIXTURE_REASONS, findings)
    maps = base / "boundary-maps"
    if maps.is_dir():
        for path in sorted(maps.glob("*.json")):
            for m in schemas.errors("lists/boundary-map.json", json.loads(path.read_text(encoding="utf-8"))):
                findings.append(common.Finding(CHECK, "fixture-invalid", common.rel(root, path), 1, m))
    fleets = base / "fleets"
    if fleets.is_dir():
        for path in sorted(fleets.glob("*.json")):
            data = json.loads(path.read_text(encoding="utf-8"))
            for f in data.get("flights", []):
                for m in schemas.errors("payloads/position.json", f["position"]) if "position" in f else []:
                    findings.append(common.Finding(CHECK, "fixture-invalid", common.rel(root, path), 1, f"flight {f['name']}: {m}"))
                for m in schemas.errors("payloads/identification.json", f["identification"]) if "identification" in f else []:
                    findings.append(common.Finding(CHECK, "fixture-invalid", common.rel(root, path), 1, f"flight {f['name']}: {m}"))
            for a in data.get("cooperative_zones", []):
                for m in schemas.errors("payloads/cooperative-zone.json", a["zone"]):
                    findings.append(common.Finding(CHECK, "fixture-invalid", common.rel(root, path), 1, f"area {a['name']}: {m}"))


def check(root: Path, report=None) -> list[common.Finding]:
    findings: list[common.Finding] = []
    if not schema_dir(root).is_dir():
        return [common.Finding(CHECK, "schema-invalid", "spec/schemas", 0, "the schemas folder does not exist")]
    if not _schema_files(root, findings):
        return findings
    schemas = Schemas(root)
    _refs(root, schemas, findings)
    _openapi(root, schemas, findings)
    trust = signed.load_trust(root)
    _examples(root, schemas, trust, findings)
    if not findings:  # an example whose schema or signature fails is reported as that, not also as wrong content
        findings += examples_content.check(root, report)
    _fixtures(root, schemas, trust, findings)
    return findings


def main(argv: list[str]) -> int:
    parser = common.base_parser(__doc__ or CHECK)
    args = parser.parse_args(argv)
    return common.finish(check(common.get_root(args.root), print))


if __name__ == "__main__":
    common.run(main)
