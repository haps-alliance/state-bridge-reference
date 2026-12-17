"""The one payload adapter (decision 0068): only this module reads a payload's shape or names a payload field.

Everything else works on the views below. Each view of a payload that an answer returns keeps the payload as it was
received, since an answer returns payloads whole and unchanged.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone

from . import schemas

_REGION_REF = "payloads/region-ref.json"
_POSITION = "payloads/position.json"
_COOPERATIVE_ZONE = "payloads/cooperative-zone.json"
_IDENTIFICATION = "payloads/identification.json"
_POLYGON = "payloads/geometry.json#/$defs/polygon"
_VERTICAL_LIMITS = "payloads/geometry.json#/$defs/vertical_limits"
_BAROMETRIC = "barometric"
_SUPERSEDED = "superseded"
_STATUSES = ("nominal", "off_nominal", "emergency")
_OFF_NOMINAL = "off_nominal"
_OPERATIONS_24X7 = "operations_24x7"

Point = tuple[float, float]  # latitude, longitude, in degrees (WGS-84)
Polygon = tuple[Point, ...]


class PayloadError(ValueError):
    """A value is not the payload it should be."""


@dataclass(frozen=True)
class Position:
    """The latest position of one flight."""

    flight: str
    operator: str
    at: int  # the payload's timestamp, seconds since 1970, UTC
    measured_at: int  # the flight's measured time (SB-1612): the last fix's time when extrapolated, else the timestamp
    freshness_s: int  # the expected minimum freshness
    point: Point
    geometric_m: float
    barometric_m: float
    extrapolated: bool
    simulated: bool
    status: str  # as a client reads it (SB-1616): nominal, off_nominal or emergency
    remark: str | None
    payload: Mapping[str, object]

    @property
    def altitudes(self) -> tuple[float, float]:
        """The two altitudes a limit or a band is tested against (SB-0612, SB-0664)."""
        return (self.barometric_m, self.geometric_m)


@dataclass(frozen=True)
class VerticalLimits:
    """A lowest and a highest altitude, with whether both bounds are barometric (SB-0637, SB-0665)."""

    lowest: float
    highest: float
    barometric: bool

    def holds(self, altitude: float) -> bool:
        """The altitude lies within the limits, the numbers compared as they stand."""
        return self.lowest <= altitude <= self.highest

    def meets(self, floor: float, ceiling: float) -> bool:
        """A floor-to-ceiling range meets the limits (SB-0674)."""
        return floor <= self.highest and ceiling >= self.lowest


@dataclass(frozen=True)
class CooperativeZone:
    """One cooperative zone."""

    area: str
    operator: str
    flights: tuple[str, ...]
    outline: Polygon
    floor_m: float  # barometric, as the ceiling is (SB-5622)
    ceiling_m: float
    starts_at: int
    ends_at: int
    superseded: bool
    superseded_at: int | None
    simulated: bool
    issued_at: int
    next_recompute_at: int
    payload: Mapping[str, object]

    def unverified(self, now: float) -> bool:
        """SB-1642: a current area whose next computation time has passed."""
        return not self.superseded and now > self.next_recompute_at


@dataclass(frozen=True)
class Identification:
    """What is fixed for a flight: its operator, the operator's contact and, when given, its aircraft."""

    operator: str
    has_aircraft: bool
    payload: Mapping[str, object]


def _require(schema: str, value: object, what: str) -> None:
    """Raise PayloadError unless the value is valid against its payload schema."""
    problems = schemas.errors(schema, value)
    if problems:
        raise PayloadError(f"not a {what}: {problems[0]}")


def _seconds(text: str) -> int:
    """An RFC 3339 time as seconds since 1970, UTC."""
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00").replace("z", "+00:00"))
    except ValueError as exc:
        raise PayloadError(f"not an RFC 3339 time: {text}") from exc
    if moment.tzinfo is None:
        raise PayloadError(f"a time with no offset: {text}")
    return int(moment.timestamp())


def region_code(region_ref: object) -> str:
    """The region a RegionRef names; raises PayloadError when the value is not a RegionRef."""
    if not isinstance(region_ref, str) or schemas.errors(_REGION_REF, region_ref):
        raise PayloadError("not a RegionRef")
    return region_ref


def _polygon_of(value: Mapping[str, object]) -> Polygon:
    """The vertices of a polygon already checked against its schema."""
    corners: list = value["vertices"]  # type: ignore[assignment]
    return tuple((float(corner["lat"]), float(corner["lng"])) for corner in corners)


def polygon(value: object) -> Polygon:
    """A polygon as its vertices, in order; raises PayloadError when the value is not a polygon."""
    _require(_POLYGON, value, "polygon")
    return _polygon_of(value)  # type: ignore[arg-type]


def region_shape(value: object) -> tuple[Polygon, ...]:
    """A region's shape in the boundary-map file: one or more polygons (decision 0056)."""
    if not isinstance(value, list) or not value:
        raise PayloadError("not a region's shape")
    return tuple(polygon(part) for part in value)


def vertical_limits(value: object) -> VerticalLimits:
    """Vertical limits, or an altitude band; raises PayloadError when the value is not one."""
    _require(_VERTICAL_LIMITS, value, "vertical limit")
    low, high = value["lower"], value["upper"]  # type: ignore[index]
    barometric = low["reference"] == _BAROMETRIC and high["reference"] == _BAROMETRIC
    return VerticalLimits(float(low["value"]), float(high["value"]), barometric)


def position(value: object) -> Position:
    """A Position payload as a view; raises PayloadError when the value is not one."""
    _require(_POSITION, value, "Position")
    where = value["position"]  # type: ignore[index]
    stamped = _seconds(value["timestamp"])  # type: ignore[index]
    given = value["operational_status"]  # type: ignore[index]
    return Position(
        flight=value["flight_id"],  # type: ignore[index]
        operator=value["operator_id"],  # type: ignore[index]
        at=stamped,
        measured_at=_seconds(value["last_fix"]["time"]) if where["extrapolated"] else stamped,  # type: ignore[index]  # SB-1612
        freshness_s=value["freshness_s"],  # type: ignore[index]
        point=(float(where["lat"]), float(where["lng"])),
        geometric_m=float(where["alt"]),
        barometric_m=float(where["pressure_altitude"]),
        extrapolated=where["extrapolated"],
        simulated=value["simulated"],  # type: ignore[index]
        status=given if given in _STATUSES else _OFF_NOMINAL,  # SB-1616
        remark=value.get("status_remark"),  # type: ignore[union-attr]
        payload=value,  # type: ignore[arg-type]
    )


def cooperative_zone(value: object) -> CooperativeZone:
    """A CooperativeZone payload as a view; raises PayloadError when the value is not one.

    The schema asks for a barometric floor and ceiling (SB-5622, decision 0061): a value in another reference is not
    a cooperative zone of V0.
    """
    _require(_COOPERATIVE_ZONE, value, "CooperativeZone")
    return _area_of(value)  # type: ignore[arg-type]


def _area_of(value: Mapping[str, object]) -> CooperativeZone:
    """Read the fields of a cooperative zone."""
    extent = value["volume"]
    floor, ceiling = extent["altitude_lower"], extent["altitude_upper"]  # type: ignore[index]
    superseded = value["state"] == _SUPERSEDED
    return CooperativeZone(
        area=value["zone_id"],  # type: ignore[arg-type]
        operator=value["operator_id"],  # type: ignore[arg-type]
        flights=tuple(value["flight_ids"]),  # type: ignore[arg-type]
        outline=_polygon_of(extent["outline_polygon"]),  # type: ignore[index]
        floor_m=float(floor["value"]),
        ceiling_m=float(ceiling["value"]),
        starts_at=_seconds(extent["time_start"]),  # type: ignore[index]
        ends_at=_seconds(extent["time_end"]),  # type: ignore[index]
        superseded=superseded,
        superseded_at=_seconds(value["superseded_at"]) if superseded else None,  # type: ignore[arg-type]
        simulated=value["simulated"],  # type: ignore[arg-type]
        issued_at=_seconds(value["issued_at"]),  # type: ignore[arg-type]
        next_recompute_at=_seconds(value["next_recompute_at"]),  # type: ignore[arg-type]
        payload=value,
    )


def flight_named(value: object) -> str | None:
    """The flight a Position names, read from a value that may fail its schema, so that an anomaly can name it
    (SB-0695); None when it gives none."""
    named = value.get("flight_id") if isinstance(value, Mapping) else None
    return named if isinstance(named, str) else None


def area_named(value: object) -> str | None:
    """The cooperative zone a CooperativeZone names, read from a value that may fail its schema (SB-0695)."""
    named = value.get("zone_id") if isinstance(value, Mapping) else None
    return named if isinstance(named, str) else None


def identification(value: object) -> Identification:
    """An Identification payload as a view; raises PayloadError when the value is not one."""
    _require(_IDENTIFICATION, value, "Identification")
    who = value["operator"]  # type: ignore[index]
    return Identification(
        operator=who["operator_id"],
        has_aircraft="aircraft" in value,  # type: ignore[operator]
        payload=value,  # type: ignore[arg-type]
    )


def new_identification(operator: str, name: str, state: str, email: str, registration: str | None = None) -> Identification:
    """The Identification an OIS holds of a flight, from what its operator gave it: one 24/7 contact by email; the
    aircraft only when it has one to give."""
    value: dict[str, object] = {
        "schema_version": "0.4",
        "operator": {
            "operator_id": operator, "name": name, "state_of_operator": state,
            "contacts": [{"role": _OPERATIONS_24X7, "email": email}],
        },
    }  # fmt: skip
    if registration is not None:
        value["aircraft"] = {"registration": registration}
    return identification(value)


def operator_alone(held: Identification) -> Identification:
    """SB-0733: the same Identification without its aircraft, for a cooperative zone of several flights."""
    if not held.has_aircraft:
        return held
    return identification({key: part for key, part in held.payload.items() if key != "aircraft"})


def fleet_at(template: Mapping[str, object], operator: str, now: int, places: Sequence[Point] | None = None) -> dict:
    """The test kit's fleet (a lab, never a protocol object): a fleet file in the shape of the vectors' fleet files
    with every operator replaced by `operator` and every time moved to `now`: each position measured 20 s ago and
    each cooperative zone running from an hour ago to six hours ahead, issued an hour ago and next looked at three
    hours ahead. Every position and area says it is simulated (SB-1630): no craft flies the lab's flights. The first and the fourth flight and the first
    cooperative zone are kept. With `places` (one point per flight kept) each flight is at its place and the cooperative
    area's outline is the box of 0.1 degree of latitude and longitude around the first place. Only this module names a
    payload field (decision 0068), so the kit asks it."""
    stamp = lambda seconds: datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
    kept = [template["flights"][0], template["flights"][3]]  # type: ignore[index]
    areas = [template["cooperative_zones"][0]]  # type: ignore[index]
    text = json.dumps({"flights": kept, "cooperative_zones": areas})
    for old in ("urn:sb:test:operator-a", "urn:sb:test:operator-b"):
        text = text.replace(old, operator)
    held = json.loads(text)
    if places is not None and len(places) != len(held["flights"]):
        raise PayloadError(f"{len(held['flights'])} places are needed, not {len(places)}")
    for index, flight in enumerate(held["flights"]):
        flight["position"]["timestamp"] = stamp(now - 20)
        flight["position"]["simulated"] = True  # SB-1630
        if places is not None:
            flight["position"]["position"]["lat"], flight["position"]["position"]["lng"] = places[index]
        position(flight["position"])  # still a position
    for entry in held["cooperative_zones"]:
        entry["zone"]["simulated"] = True  # SB-1630
        entry["zone"]["issued_at"] = stamp(now - 3600)
        entry["zone"]["next_recompute_at"] = stamp(now + 3 * 3600)
        entry["zone"]["volume"]["time_start"] = stamp(now - 3600)
        entry["zone"]["volume"]["time_end"] = stamp(now + 6 * 3600)
        if places is not None:
            # READING R6-2: the text gives a lab's cooperative zone no size: with places, its outline is the box of 0.1
            # degree of latitude and longitude around the first place.
            south, north = max(places[0][0] - 0.1, -90.0), min(places[0][0] + 0.1, 90.0)
            west, east = places[0][1] - 0.1, places[0][1] + 0.1
            entry["zone"]["volume"]["outline_polygon"]["vertices"] = [
                {"lat": lat, "lng": lng} for lat, lng in ((south, west), (south, east), (north, east), (north, west))
            ]
        cooperative_zone(entry["zone"])  # still a cooperative zone
    return {"operators": [{"id": operator, "complete": True}], **held}
