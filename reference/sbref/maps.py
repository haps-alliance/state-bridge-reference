"""The boundary-map file: its version, its hash and the state it assigns each region to (decision 0044)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from . import geo, jose, payloads, schemas

_SCHEMA = "lists/boundary-map.json"


@dataclass(frozen=True)
class BoundaryMap:
    """One boundary-map file as a receiver holds it."""

    version: str
    sha256: str  # SB-0143: of the file's exact bytes
    assignment: Mapping[str, str]  # region code -> the code of the state the file assigns it to
    shapes: Mapping[str, tuple[payloads.Polygon, ...]]  # region code -> its own shape, with no buffer (SB-0658)
    raw: bytes
    unsound: tuple[str, ...] = ()  # the regions whose shape is not a polygon: crossing edges, a repeated vertex or a
    # last vertex equal to the first (SB-5506); the file is used all the same


def read_map(raw: bytes) -> BoundaryMap:
    """Read a boundary-map file; raises ValueError when the bytes are not one."""
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("not UTF-8 JSON") from exc
    problems = schemas.errors(_SCHEMA, value)
    if problems:
        raise ValueError(f"not a boundary-map file: {problems[0]}")
    assignment: dict[str, str] = {}
    shapes: dict[str, tuple[payloads.Polygon, ...]] = {}
    for entry in value["regions"]:
        code = payloads.region_code(entry["region"])
        if code in assignment:
            raise ValueError(f"region {code} appears twice")
        assignment[code] = entry["state"]
        shapes[code] = payloads.region_shape(entry["shape"])
    unsound = tuple(code for code, shape in shapes.items() if any(not _polygon(part) for part in shape))
    return BoundaryMap(
        value["version"], jose.sha256_b64url(raw), MappingProxyType(assignment), MappingProxyType(shapes), raw, unsound
    )


def _polygon(vertices: payloads.Polygon) -> bool:
    """SB-0662: no crossing edges, no repeated vertex (the last and the first included)."""
    return not (geo.edges_cross(vertices) or geo.repeated_vertex(vertices))
