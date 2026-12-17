"""The one payload adapter (decision 0068). Only this module knows the field names of the Position, CooperativeZone and
Identification payloads, so that a later payload version changes it alone: the verifier and the checks read a payload
through the views and the `*_named` readers here."""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone

from .ids import det_uuid


SCHEMA_VERSION = "0.4"


class PayloadError(ValueError):
    """A payload this adapter cannot read."""


def rfc3339(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def epoch(text: str) -> int:
    return int(datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())


def polygon(vertices) -> dict:
    return {"vertices": [{"lat": lat, "lng": lng} for lat, lng in vertices]}


def read_polygon(d: dict) -> list[tuple[float, float]]:
    try:
        return [(v["lat"], v["lng"]) for v in d["vertices"]]
    except (KeyError, TypeError) as e:
        raise PayloadError(f"not a polygon: {e}") from e


def position(f: dict) -> dict:
    """A Position of a world flight `f`: its defaults give a valid, nominal, measured position."""
    lat, lng, alt, pressure = f["lat"], f["lng"], f["alt"], f["pressure_altitude"]
    out = {
        "schema_version": SCHEMA_VERSION,
        "flight_id": det_uuid("flight:" + f["name"]),
        "operator_id": f["operator"],
        "simulated": f.get("simulated", False),
        "timestamp": rfc3339(f.get("estimated", f["measured"])),
        "freshness_s": f["freshness_s"],
        "operational_status": f.get("operational_status", "nominal"),
    }
    if "status_remark" in f:
        out["status_remark"] = f["status_remark"]
    where = {"lat": lat, "lng": lng, "alt": alt, "pressure_altitude": pressure,
             "accuracy_h_m": f.get("accuracy_h_m", 50), "accuracy_v_m": f.get("accuracy_v_m", 30),
             "extrapolated": f["extrapolated"]}
    if "pressure_altitude_accuracy_m" in f:
        where["pressure_altitude_accuracy_m"] = f["pressure_altitude_accuracy_m"]
    out["position"] = where
    if f["extrapolated"]:
        fix = f.get("last_fix", {})
        out["last_fix"] = {"time": rfc3339(f["measured"]), "lat": fix.get("lat", lat), "lng": fix.get("lng", lng),
                           "alt": fix.get("alt", alt), "pressure_altitude": fix.get("pressure_altitude", pressure)}
    out["track"] = f.get("track", 90)
    if "heading" in f:
        out["heading"] = f["heading"]
    out["ground_speed"] = f.get("ground_speed", 15)
    out["vertical_speed"] = f.get("vertical_speed", 0)
    for key in ("squawk", "speed_accuracy_mps", "vertical_speed_accuracy_mps"):
        if key in f:
            out[key] = f[key]
    return out


def _operator_name(operator_id: str) -> str:
    """A neutral name for a test operator, from the last part of its ID: urn:sb:test:operator-a is "Operator A"."""
    return operator_id.rsplit(":", 1)[-1].replace("-", " ").title()


def _state_of_operator(operator_id: str) -> str:
    """The upper-cased assigner part of a test participant ID when it has two letters (urn:sb:xa:operator-a is XA), else XA."""
    parts = operator_id.split(":")
    assigner = parts[2] if len(parts) > 3 else ""
    return assigner.upper() if len(assigner) == 2 and assigner.isalpha() else "XA"


def identification(operator_id: str, flight_name: str, aircraft: bool = True) -> dict:
    """An Identification of a flight: its operator part and, unless `aircraft` is false, an aircraft part with a registration.
    Test values only."""
    host = operator_id.rsplit(":", 1)[-1]
    out = {"schema_version": SCHEMA_VERSION,
           "operator": {"operator_id": operator_id, "name": _operator_name(operator_id),
                        "state_of_operator": _state_of_operator(operator_id),
                        "contacts": [{"role": "operations_24x7", "email": f"operations@{host}.example.test"}]}}
    if aircraft:
        out["aircraft"] = {"registration": "TEST-" + flight_name}
    return out


def fleet_flight(f: dict) -> dict:
    """One flight entry of a fleet file, from a flight of the test world: its `name`, `flight_id` and `operator_id`, its latest
    `position` unless the world says `"position": false` (the OIS holds none), and its `identification` unless the world says
    `"identification": false`, with no aircraft part when it says `"aircraft": false`."""
    entry = {"name": f["name"], "flight_id": det_uuid("flight:" + f["name"]), "operator_id": f["operator"]}
    if f.get("position", True) is not False:
        entry["position"] = position(f)
    if f.get("identification", True) is not False:
        entry["identification"] = identification(f["operator"], f["name"], f.get("aircraft", True) is not False)
    return entry


def has_aircraft(ident: dict | None) -> bool:
    """Whether an Identification holds an aircraft part."""
    return isinstance(ident, dict) and "aircraft" in ident


@dataclass(frozen=True)
class PositionView:
    flight_id: str
    operator_id: str
    measured: int
    freshness_s: int
    lat: float
    lng: float
    geometric_m: float
    barometric_m: float
    extrapolated: bool
    simulated: bool
    operational_status: str


def read_position(d: dict) -> PositionView:
    try:
        p = d["position"]
        # The measured time is the last fix's when the position is extrapolated, else its timestamp (SB-1612).
        measured = epoch(d["last_fix"]["time"]) if p["extrapolated"] else epoch(d["timestamp"])
        return PositionView(
            flight_id=d["flight_id"], operator_id=d["operator_id"], measured=measured,
            freshness_s=d["freshness_s"], lat=p["lat"], lng=p["lng"], geometric_m=p["alt"],
            barometric_m=p["pressure_altitude"], extrapolated=p["extrapolated"],
            simulated=d["simulated"], operational_status=d["operational_status"],
        )
    except (KeyError, TypeError, ValueError) as e:
        raise PayloadError(f"not a position: {e}") from e


def read_fleet_flight(entry: dict) -> PositionView | None:
    """The latest position of a fleet file's flight, its ID and operator read from the entry, or None when the OIS holds none."""
    if "position" not in entry:
        return None
    return replace(read_position(entry["position"]), flight_id=entry["flight_id"], operator_id=entry["operator_id"])


def _altitude(value: float, reference: str) -> dict:
    return {"value": value, "reference": reference, "units": "M"}


def cooperative_zone(a: dict) -> dict:
    out = {
        "schema_version": SCHEMA_VERSION,
        "zone_id": det_uuid("area:" + a["name"]),
        "operator_id": a["operator"],
        "flight_ids": [det_uuid("flight:" + n) for n in a["flights"]],
        "simulated": a.get("simulated", False),
        "volume": {
            "outline_polygon": polygon(a["polygon"]),
            "altitude_lower": _altitude(a["altitude_lower"], a["reference"]),
            "altitude_upper": _altitude(a["altitude_upper"], a["reference"]),
            "time_start": a["time_start"], "time_end": a["time_end"],
        },
        "issued_at": a.get("issued_at") or rfc3339(epoch(a["time_start"]) - 3600),
        "approval_status": "declared",
        "state": a.get("state", "current"),
    }
    if "superseded_at" in a:
        out["superseded_at"] = a["superseded_at"]
    out["next_recompute_at"] = a.get("next_recompute_at") or rfc3339((epoch(a["time_start"]) + epoch(a["time_end"])) // 2)
    return out


@dataclass(frozen=True)
class AreaView:
    zone_id: str
    operator_id: str
    flight_ids: list[str]
    outline: list[tuple[float, float]]
    lower_m: float
    upper_m: float
    time_start: int
    time_end: int
    superseded: bool
    simulated: bool


def read_cooperative_zone(d: dict) -> AreaView:
    try:
        v = d["volume"]
        lower, upper = read_vertical({"lower": v["altitude_lower"], "upper": v["altitude_upper"]})
        return AreaView(
            zone_id=d["zone_id"], operator_id=d["operator_id"], flight_ids=list(d["flight_ids"]),
            outline=read_polygon(v["outline_polygon"]), lower_m=lower, upper_m=upper,
            time_start=epoch(v["time_start"]), time_end=epoch(v["time_end"]), superseded=d["state"] == "superseded",
            simulated=d["simulated"],
        )
    except (KeyError, TypeError, ValueError) as e:
        raise PayloadError(f"not a cooperative zone: {e}") from e


def read_vertical(d: dict) -> tuple[float, float]:
    """(lower, upper) of a vertical-limits object. A limit or a band is barometric in both bounds (decision 0061): a bound
    that names another reference is an error, which an authorization answers with limit-not-evaluable and a request with
    malformed."""
    try:
        lower, upper = d["lower"], d["upper"]
        if lower["reference"] != "barometric" or upper["reference"] != "barometric":
            raise PayloadError("a vertical limit is barometric in both bounds")
        return lower["value"], upper["value"]
    except (KeyError, TypeError) as e:
        raise PayloadError(f"not vertical limits: {e}") from e


def position_within(view: PositionView, lower: float, upper: float) -> bool:
    """A position passes a vertical limit or a band when either of its two altitudes lies within it, the numbers compared as
    they stand with no conversion (decision 0061, point 3): it is left out only when both lie outside."""
    return lower <= view.barometric_m <= upper or lower <= view.geometric_m <= upper


def area_within(area: "AreaView", lower: float, upper: float) -> bool:
    """A cooperative zone passes a limit or a band when its barometric floor-to-ceiling range meets it (decision 0061, point 4)."""
    return not (area.upper_m < lower or area.lower_m > upper)


def _named(value: object, key: str) -> str | None:
    found = value.get(key) if isinstance(value, dict) else None
    return found if isinstance(found, str) else None


def flight_named(value: object) -> str | None:
    """The flight ID of a position that may fail its schema, or None."""
    return _named(value, "flight_id")


def area_named(value: object) -> str | None:
    """The area ID of a cooperative zone that may fail its schema, or None."""
    return _named(value, "zone_id")


def operator_named(value: object) -> str | None:
    """The operator ID of a position or a cooperative zone that may fail its schema, or None."""
    return _named(value, "operator_id")


def identification_operator(value: object) -> str | None:
    """The operator ID inside an Identification that may fail its schema, or None."""
    return _named(value.get("operator") if isinstance(value, dict) else None, "operator_id")


def zone_ids_of(entries) -> dict:
    """The cooperative zones of a fleet file's entries, read, by area ID."""
    return {view.zone_id: view for view in (read_cooperative_zone(e["zone"]) for e in entries)}


def held_positions(positions) -> dict:
    """The positions a client holds, read, by flight ID."""
    return {view.flight_id: view for view in (read_position(p) for p in positions)}


def expected_ids(claims: dict) -> tuple[list[str], dict, list[tuple[str, bool]]]:
    """For the examples check: the flight IDs of an area answer's flights, the credentials of each by flight ID, and the cooperative
    areas as (area ID, extends beyond)."""
    flights = [(flight_named(f["position"]), f["credentials"]) for f in claims["flights"]]
    return ([fid for fid, _ in flights], {fid: creds for fid, creds in flights},
            [(area_named(a["zone"]), a["extends_beyond"]) for a in claims["cooperative_zones"]])
