"""The schemas of spec/schemas, loaded as one registry so that their relative references resolve."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

import jsonschema
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

_BASE = "https://sbref.invalid/schemas/"

# SB-0131: the typ of each signed object, with the schema its claims follow (section 1).
TYP_SCHEMA: dict[str, str] = {
    "sb-area-query+jwt": "messages/area-query.json",
    "sb-area-response+jwt": "messages/area-response.json",
    "sb-id-query+jwt": "messages/id-query.json",
    "sb-id-response+jwt": "messages/id-response.json",
    "sb-check-in+jwt": "messages/check-in.json",
    "sb-check-in-receipt+jwt": "messages/check-in-receipt.json",
    "sb-list+jwt": "lists/list.json",
    "sb-fault-report+jwt": "messages/fault-report.json",
    "sb-fault-report-receipt+jwt": "messages/fault-report-receipt.json",
    "sb-authorization+jwt": "messages/authorization.json",
    "sb-compliance+jwt": "messages/compliance.json",
    "sb-problem+jwt": "messages/problem.json",
}


def schema_dir() -> Path:
    """The folder spec/schemas of this repository, found from this file's location."""
    return Path(__file__).resolve().parents[2] / "spec" / "schemas"


@lru_cache(maxsize=1)
def _registry() -> Registry:
    """One registry over every schema file, each under the URI its relative references imply."""
    root = schema_dir()
    registry: Registry = Registry()
    for path in sorted(root.rglob("*.json")):
        contents = json.loads(path.read_text(encoding="utf-8"))
        resource = Resource.from_contents(contents, default_specification=DRAFT202012)
        registry = registry.with_resource(_BASE + path.relative_to(root).as_posix(), resource)
    return registry


@lru_cache(maxsize=None)
def validator(name: str) -> jsonschema.Draft202012Validator:
    """A validator for the schema named relative to spec/schemas, such as messages/area-query.json."""
    return jsonschema.Draft202012Validator({"$ref": _BASE + name}, registry=_registry())


def failures(name: str, instance: object) -> list[tuple[tuple[str | int, ...], str]]:
    """Every way the instance fails the schema: where in the instance, as the steps from its root, and why."""
    return [(tuple(error.absolute_path), error.message) for error in validator(name).iter_errors(instance)]


def errors(name: str, instance: object) -> list[str]:
    """Readable messages for every way the instance fails the schema, sorted; empty when it is valid."""
    found = []
    for path, message in failures(name, instance):
        where = "/".join(str(step) for step in path)
        found.append(f"{where or '(root)'}: {message}")
    return sorted(found)


def property_names(name: str, *path: str) -> frozenset[str]:
    """The properties a schema names, at its top level or under the property path given."""
    node = _registry()[_BASE + name].contents
    for step in path:
        node = node["properties"][step]
    return frozenset(node.get("properties", {}))
