"""The test of each ID of an identification query (SB-0715, SB-0716, SB-0720 to SB-0724, SB-0732, SB-0733).

There is no request area: each ID is tested on its own against what the kept chains allow, a flight by its latest
position or by a current cooperative zone that covers it, a cooperative zone for itself.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from .. import authz, payloads
from ..trust import Trust
from . import area as areas
from . import selection
from .area import APART, IDENTIFICATION, ChainArea
from .errors import Refused
from .gates import IdQuery
from .state import Fleet

BY_POSITION, BY_AREA = "position", "cooperative-zone"


@dataclass(frozen=True)
class Result:
    """What the answer says of one ID asked: identified, with what covers it, or not available (SB-0724)."""

    flight: str | None  # the ID asked, when it was asked as a flight's
    area: str | None  # or as a cooperative zone's
    identification: payloads.Identification | None = None  # None: not available, and nothing more
    credentials: tuple[str, ...] = ()  # the root credential of every kept chain that covers it (SB-0732)
    by: str | None = None  # for a flight identified: how it was found
    operator: str | None = None  # of an ID identified, for the row


def kept(trust: Trust, valid: Sequence[authz.Chain]) -> tuple[ChainArea, ...]:
    """SB-0715, SB-0716: the valid chains whose every link grants identification, each cut to its authority's
    statement in that statement's current version, a region capped off identification left out; with none, the
    refusal, which is gate 7's here."""
    granting = [chain for chain in valid if IDENTIFICATION in chain.scopes]
    if not granting:
        raise Refused(7, "scope-not-granted", signed=True)
    return tuple(areas.chain_area(trust, chain, None, IDENTIFICATION) for chain in granting)


def _current(area: payloads.CooperativeZone, now: int) -> bool:
    """Decision 0047: a cooperative zone is current while it is not superseded and its end time has not passed."""
    return not area.superseded and now <= area.ends_at


def _roots(chains: Sequence[ChainArea]) -> tuple[str, ...]:
    """SB-0732: the root credential of each chain, by `jti`, in the order of the query, each once."""
    ordered = sorted(chains, key=lambda chain: chain.chain.credential.index)
    return tuple(dict.fromkeys(chain.root for chain in ordered))


def _by_position(chain: ChainArea, position: payloads.Position | None) -> bool:
    """SB-0721: the flight's latest position lies inside what the chain allows, within its limits, in every link."""
    return position is not None and all(selection.link_takes_flight(link, position) for link in chain.links)


def _by_area(
    chain: ChainArea,
    operator: str,
    position: payloads.Position | None,
    covering: Sequence[payloads.CooperativeZone],
) -> bool:
    """SB-0721, SB-0674: a current cooperative zone that covers the flight intersects what the chain allows, and the
    flight passes the chain's limits: on its own position where one is held, never on the area's volume; where none
    is, on the area's barometric floor-to-ceiling range, as an area is tested, one area that passes being enough."""
    if position is not None:
        if not all(selection.within_limits(link.grant, operator, position.altitudes) for link in chain.links):
            return False
        return any(all(link.reach(area.outline) != APART for link in chain.links) for area in covering)
    if not all(selection.within_limits(link.grant, operator, None) for link in chain.links):
        return False
    return any(selection.chain_reach(chain, area) != APART for area in covering)


def _operator_alone(fleet: Fleet, operator: str) -> payloads.Identification:
    """SB-0732: the Identification of an operator alone, from what the OIS knows of the operator it answers for: the
    operator part of an Identification it holds of another of that operator's flights; failing that, a fallback the
    reference makes from the operator's ID alone.

    READING R7-1: the text does not say where the name, the state and the contact of an operator with no
    Identification held come from, and the schema requires all three. The reference makes them up: the name is the last
    part of the ID, the state is the assigner part of the ID upper-cased when it is two letters (else `ZZ`), and the one
    24/7 contact is an email at `.invalid`. They are placeholders, not what the operator gave."""
    for held in fleet.identifications.values():
        if held.operator == operator:
            return payloads.operator_alone(held)
    name = operator.rsplit(":", 1)[-1]
    parts = operator.split(":")
    assigner = parts[2] if len(parts) > 2 else ""
    state = assigner.upper() if len(assigner) == 2 and assigner.isalpha() else "ZZ"
    return payloads.new_identification(operator, name, state, f"operations@{name}.invalid")


def _flight(flight: str, fleet: Fleet, recorded: Sequence[str], chains: Sequence[ChainArea], now: int) -> Result:
    """SB-0721, SB-0724, SB-0732: one flight ID, by its position first, else by its cooperative zone."""
    position = next((held for held in fleet.positions if held.flight == flight), None)
    covering = [area for area in fleet.areas if flight in area.flights and _current(area, now)]
    operator = position.operator if position is not None else next((area.operator for area in covering), None)
    if operator is None or operator not in recorded:
        return Result(flight, None)
    held = fleet.identifications.get(flight) or _operator_alone(fleet, operator)  # SB-0732: with none, the operator alone
    by_position = [chain for chain in chains if _by_position(chain, position)]
    by_area = [chain for chain in chains if _by_area(chain, operator, position, covering)]
    if not by_position and not by_area:
        return Result(flight, None)
    by = BY_POSITION if by_position else BY_AREA
    return Result(flight, None, held, _roots(by_position + by_area), by, operator)


def _identification_of(area: payloads.CooperativeZone, fleet: Fleet) -> payloads.Identification:
    """SB-0733, SB-0732: the area's operator and its contact, with the aircraft only when the area belongs to one
    flight whose Identification gives one; the operator alone when the OIS holds none of the area's flights."""
    held = [fleet.identifications[flight] for flight in area.flights if flight in fleet.identifications]
    if not held:
        return _operator_alone(fleet, area.operator)
    return held[0] if len(area.flights) == 1 else payloads.operator_alone(held[0])


def _area(zone_id: str, fleet: Fleet, recorded: Sequence[str], chains: Sequence[ChainArea], now: int) -> Result:
    """SB-0722, SB-0724: one cooperative-zone ID: a current area, tested for itself as SB-0674 tests one."""
    area = next((held for held in fleet.areas if held.area == zone_id), None)
    if area is None or not _current(area, now) or area.operator not in recorded:
        return Result(None, zone_id)
    covering = [chain for chain in chains if selection.chain_reach(chain, area) != APART]
    held = _identification_of(area, fleet)
    if not covering:
        return Result(None, zone_id)
    return Result(None, zone_id, held, _roots(covering), None, area.operator)


def results(
    query: IdQuery, fleet: Fleet, recorded: Sequence[str], chains: Sequence[ChainArea], now: int
) -> tuple[Result, ...]:
    """SB-0720, SB-0731: exactly one result per ID asked: the flight IDs first, then the cooperative-zone IDs,
    each in the query's order."""
    flights = [_flight(flight, fleet, recorded, chains, now) for flight in query.flights]
    return tuple(flights + [_area(area, fleet, recorded, chains, now) for area in query.areas])
