"""The JSON Schemas of spec/schemas, loaded into one registry so relative $refs resolve."""
from __future__ import annotations

import copy
import json
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

# typ -> claims schema, relative to spec/schemas
TYP_SCHEMAS = {
    "sb-area-query+jwt": "messages/area-query.json",
    "sb-area-response+jwt": "messages/area-response.json",
    "sb-problem+jwt": "messages/problem.json",
    "sb-authorization+jwt": "messages/authorization.json",
    "sb-list+jwt": "lists/list.json",
    "sb-compliance+jwt": "messages/compliance.json",
    "sb-check-in+jwt": "messages/check-in.json",
    "sb-check-in-receipt+jwt": "messages/check-in-receipt.json",
    "sb-id-query+jwt": "messages/id-query.json",
    "sb-id-response+jwt": "messages/id-response.json",
    "sb-fault-report+jwt": "messages/fault-report.json",
    "sb-fault-report-receipt+jwt": "messages/fault-report-receipt.json",
}
HEADER_SCHEMA = "common/jws-header.json"


def schema_dir(root: Path) -> Path:
    return root / "spec" / "schemas"


class Schemas:
    def __init__(self, root: Path):
        self.dir = schema_dir(root).resolve()
        self.files: dict[str, dict] = {}
        resources = []
        for path in sorted(self.dir.rglob("*.json")):
            contents = json.loads(path.read_text(encoding="utf-8"))
            self.files[path.relative_to(self.dir).as_posix()] = contents
            resources.append((path.as_uri(), Resource.from_contents(contents, default_specification=DRAFT202012)))
        self.registry = Registry().with_resources(resources)

    def uri(self, rel: str) -> str:
        return (self.dir / rel).as_uri()

    def validator(self, rel: str) -> Draft202012Validator:
        return Draft202012Validator(
            {"$ref": self.uri(rel)}, registry=self.registry, format_checker=Draft202012Validator.FORMAT_CHECKER)

    def for_typ(self, typ: str) -> Draft202012Validator | None:
        rel = TYP_SCHEMAS.get(typ)
        return self.validator(rel) if rel else None

    def errors(self, rel: str, instance: object) -> list[str]:
        v = self.validator(rel)
        try:
            found = sorted(v.iter_errors(instance), key=lambda e: list(map(str, e.absolute_path)))
        except Exception as e:  # a reference that does not resolve: the schemas check reports it as such
            return [f"(root): the schema could not be applied ({type(e).__name__})"]
        return [f"{'/'.join(str(p) for p in e.absolute_path) or '(root)'}: {e.message[:160]}" for e in found]

    def errors_without_payloads(self, rel: str, instance: object) -> list[str]:
        """Like errors, with every reference to a payload schema (payloads/) taken as any value: a payload that fails
        its own schema is an anomaly of that flight or area, never of the whole message (SB-0695)."""
        def mask(node):
            if isinstance(node, dict):
                if "$ref" in node and "payloads/" in str(node["$ref"]):
                    return {}
                return {k: mask(v) for k, v in node.items()}
            if isinstance(node, list):
                return [mask(v) for v in node]
            return node

        schema = mask(copy.deepcopy(self.files[rel]))
        schema["$id"] = self.uri(rel)
        v = Draft202012Validator(schema, registry=self.registry, format_checker=Draft202012Validator.FORMAT_CHECKER)
        found = sorted(v.iter_errors(instance), key=lambda e: list(map(str, e.absolute_path)))
        return [f"{'/'.join(str(p) for p in e.absolute_path) or '(root)'}: {e.message[:160]}" for e in found]
