"""The test world and its placeholders (fixtures/world.json in the vectors folder)."""
from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import jws, payloads
from .paths import vectors_dir
from .ids import det_uuid

_OBJECTS = ('$position', '$repeat_string', '$repeat_item')
_T = re.compile(r"\$T(?:([+-])(\d+))?")


class PlaceholderError(ValueError):
    """An unknown or unresolvable placeholder."""


def load_world(root: Path) -> dict:
    return json.loads((vectors_dir(root) / "fixtures" / "world.json").read_text(encoding="utf-8"))


@dataclass
class Context:
    """What placeholders resolve against. A field left empty makes its placeholder an error."""
    time: int
    subjects: dict[str, str] = field(default_factory=dict)
    boundary_sha: dict[str, str] = field(default_factory=dict)
    auth_jti: dict[str, str] = field(default_factory=dict)
    auth_jws: dict[str, str] = field(default_factory=dict)
    request_jti: str | None = None
    request_jws: str | None = None
    base_fleet: dict | None = None
    defaults: dict | None = None
    x5c: dict[str, list[str]] = field(default_factory=dict)  # identity -> its certificate chain
    x5t: dict[str, str] = field(default_factory=dict)  # identity -> the thumbprint of its certificate
    # type (list, auth, compliance, fleet, map, cert, crl, derived) -> name -> path relative to the vectors folder
    paths: dict[str, dict[str, str]] = field(default_factory=dict)


def resolve(value, ctx: Context, key: str | None = None):
    """Resolve placeholders in a value, recursively over dicts and lists."""
    if isinstance(value, dict):
        if len(value) == 1:
            (only,) = value
            if only in _OBJECTS:
                return _resolve_object(only, value[only], ctx)
        # A key may itself be a placeholder, such as "$flight:F1"; an unknown one is an error.
        return {(_resolve_string(k, ctx, None) if k.startswith("$") else k): resolve(v, ctx, k) for k, v in value.items()}
    if isinstance(value, list):
        return [resolve(v, ctx) for v in value]
    if isinstance(value, str) and value.startswith("$"):
        return _resolve_string(value, ctx, key)
    return value


def _resolve_object(name: str, arg, ctx: Context):
    if name == "$position":
        return payloads.position(arg)
    if name == "$repeat_string":
        return arg["text"] * arg["count"]
    if name == "$repeat_item":
        return [copy.deepcopy(resolve(arg["item"], ctx)) for _ in range(arg["count"])]
    raise PlaceholderError(f"unknown object key {name}")


def _need(value, what: str):
    if value is None:
        raise PlaceholderError(f"{what} is not available here")
    return value


def _lookup(table: dict, name: str, what: str):
    if name not in table:
        raise PlaceholderError(f"unknown {what} {name!r}")
    return table[name]


def _fleet_item(ctx: Context, group: str, name: str) -> dict:
    fleet = _need(ctx.base_fleet, "the base fleet")
    for item in fleet[group]:
        if item["name"] == name:
            return item
    raise PlaceholderError(f"unknown {group} {name!r}")


def _resolve_string(text: str, ctx: Context, key: str | None):
    m = _T.fullmatch(text)
    if m:
        return ctx.time + (int(m.group(2)) if m.group(1) == "+" else -int(m.group(2)) if m.group(1) else 0)
    if text == "$request_jti":
        return _need(ctx.request_jti, "the request jti")
    if text == "$sha256:request":
        return jws.b64url(hashlib.sha256(_need(ctx.request_jws, "the request").encode("ascii")).digest())
    if text == "$default":
        defaults = _need(ctx.defaults, "expected_defaults")
        return resolve(copy.deepcopy(_lookup(defaults, key, "default")), ctx)
    kind, sep, arg = text.partition(":")
    if sep:
        if kind == "$uuid":
            return det_uuid(arg)
        if kind == "$jti":
            return _lookup(ctx.auth_jti, arg, "authorization")
        if kind == "$jws":
            return _lookup(ctx.auth_jws, arg, "authorization")
        if kind == "$flight":
            return det_uuid("flight:" + arg)
        if kind == "$area":
            return det_uuid("area:" + arg)
        if kind == "$x5c":
            return list(_lookup(ctx.x5c, arg, "identity"))
        if kind == "$cert":
            return _lookup(ctx.x5c, arg, "identity")[0]
        if kind == "$x5t":
            return _lookup(ctx.x5t, arg, "identity")
        if kind == "$path":
            ptype, _, name = arg.partition(":")
            return _lookup(_lookup(ctx.paths, ptype, "path type"), name, f"{ptype} file")
        if kind == "$subject":
            return _lookup(ctx.subjects, arg, "certificate")
        if kind == "$sha256" and arg.startswith("boundary-map:"):
            return _lookup(ctx.boundary_sha, arg[len("boundary-map:"):], "boundary map")
        if kind == "$position":
            return payloads.position(_fleet_item(ctx, "flights", arg))
        if kind == "$cooperative_zone":
            return payloads.cooperative_zone(_fleet_item(ctx, "cooperative_zones", arg))
    raise PlaceholderError(f"unknown placeholder {text!r}")
