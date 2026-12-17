"""Selection (SB-0670 to SB-0679, SB-5612): the flights and the cooperative zones an answer returns.

The tests of a position and of a cooperative zone against a chain and against the request's items are written once
here, for the OIS that selects and for the data client that reruns them on the answer (SB-0694, SB-5606): the
client gives its tolerance (P-30) as a margin, the OIS gives none.
"""

from __future__ import annotations

from collections.abc import Collection, Sequence
from dataclasses import dataclass
from typing import TypeVar

from .. import authz, geo, params, payloads
from .area import APART, INSIDE, MEETS, Applied, ChainArea, LinkArea
from .gates import Item, Query
from .state import Fleet

_Chain = TypeVar("_Chain", authz.Rebuilt, ChainArea)


@dataclass(frozen=True)
class Selected:
    """What an answer returns."""

    flights: tuple[tuple[payloads.Position, tuple[str, ...]], ...]  # each with its root credentials (SB-0678)
    left_out: int  # the flights a truncated answer leaves out (SB-0679)
    areas: tuple[tuple[payloads.CooperativeZone, bool], ...]  # each with whether it extends beyond (SB-0673)


def within_limits(grant: authz.Grant, operator: str, altitudes: Sequence[float] | None) -> bool:
    """SB-0664: a flight's operator is among those a link names, and either of its position's two altitudes lies
    within the link's vertical limits; with no position held, there is no altitude to test (SB-0721, SB-0743)."""
    if grant.operators is not None and operator not in grant.operators:
        return False
    if altitudes is None or grant.vertical is None:
        return True
    return any(grant.vertical.holds(altitude) for altitude in altitudes)


def tagged(chains: Sequence[_Chain], credentials: Collection[str]) -> list[_Chain]:
    """SB-0694, SB-0743: the chains whose root credential a flight is tagged with."""
    return [chain for chain in chains if chain.root in credentials]


def link_takes_flight(link: LinkArea, position: payloads.Position, margin_nm: float = 0.0) -> bool:
    """SB-0663, SB-0664: inside what the link allows, on either altitude within its limits, of its operators."""
    return within_limits(link.grant, position.operator, position.altitudes) and link.holds(position.point, margin_nm)


def chain_takes_flight(chain: ChainArea, position: payloads.Position, margin_nm: float = 0.0) -> bool:
    """SB-0663, SB-0664: the flight passes a chain when it passes every link of it."""
    return all(link_takes_flight(link, position, margin_nm) for link in chain.links)


def in_items(point: payloads.Point, items: Sequence[Item], margin_nm: float = 0.0) -> bool:
    """SB-0663: the point lies inside one of the request items given, those kept or partly outside."""
    return any(geo.near(point, shape, margin_nm) for item in items for shape in item.shapes)


def _asked_for_flight(query: Query, fleet: Fleet, position: payloads.Position) -> bool:
    """SB-0612, SB-0614: within the request's altitude band, and named by its ID filters when it has any."""
    if query.band is not None and not any(query.band.holds(altitude) for altitude in position.altitudes):
        return False
    if query.flight_ids is None and query.zone_ids is None:
        return True
    if position.flight in (query.flight_ids or ()):
        return True
    named = (area for area in fleet.areas if area.area in (query.zone_ids or ()))
    return any(position.flight in area.flights for area in named)


def _credentials(position: payloads.Position, applied: Applied) -> tuple[str, ...]:
    """SB-0678: the root credential of every chain the flight passes, in the order of the request."""
    covering = [chain for chain in applied.chains if chain_takes_flight(chain, position)]
    covering.sort(key=lambda chain: chain.chain.credential.index)
    return tuple(dict.fromkeys(chain.root for chain in covering))


def _flights(
    query: Query, fleet: Fleet, recorded: Sequence[str], applied: Applied
) -> list[tuple[payloads.Position, tuple[str, ...]]]:
    """SB-0670, SB-0671, SB-0663: every airborne flight whose latest position passes the tests."""
    found = []
    for position in fleet.positions:
        if position.operator not in recorded or not _asked_for_flight(query, fleet, position):
            continue
        in_item = query.wildcard or in_items(position.point, applied.live)
        tags = _credentials(position, applied) if in_item else ()
        if tags:
            found.append((position, tags))
    return found


def _link_reach_of_area(link: LinkArea, area: payloads.CooperativeZone, margin_nm: float) -> int:
    """SB-0674: how the area's outline sits in a link, when its operator and its range pass the link's limits."""
    grant = link.grant
    if grant.operators is not None and area.operator not in grant.operators:
        return APART
    if grant.vertical is not None and not grant.vertical.meets(area.floor_m, area.ceiling_m):
        return APART
    return link.reach(area.outline, margin_nm=margin_nm)


def _asked_for_area(query: Query, area: payloads.CooperativeZone) -> bool:
    """SB-0612, SB-0674, SB-0615: the request's altitude band and its ID filters, for a cooperative zone."""
    if query.band is not None and not query.band.meets(area.floor_m, area.ceiling_m):
        return False
    if query.zone_ids is not None:
        return area.area in query.zone_ids
    if query.flight_ids is not None:
        return any(flight in query.flight_ids for flight in area.flights)
    return True


def area_reach(
    wildcard: bool,
    items: Sequence[Item],
    chains: Sequence[ChainArea],
    area: payloads.CooperativeZone,
    margin_nm: float = 0.0,
) -> int:
    """SB-0673: whether the area lies inside one item, of those kept or partly outside, and one chain, only reaches
    into them, or neither; SB-5606: with a margin, every shape taken that far outward."""
    if wildcard:
        among_items = INSIDE
    else:
        among_items = max((_item_reach(item.shapes, area.outline, margin_nm) for item in items), default=APART)
    among_chains = max((chain_reach(chain, area, margin_nm) for chain in chains), default=APART)
    return min(among_items, among_chains)


def _item_reach(shapes: Sequence[payloads.Polygon], outline: payloads.Polygon, margin_nm: float) -> int:
    """How an outline sits in a request item's shape."""
    if margin_nm >= 0.0 and any(geo.within(outline, shape) for shape in shapes):
        return INSIDE
    return MEETS if any(geo.meets(outline, shape, margin_nm) for shape in shapes) else APART


def chain_reach(chain: ChainArea, area: payloads.CooperativeZone, margin_nm: float = 0.0) -> int:
    """How an area sits in what a chain allows: the least of its links."""
    return min(_link_reach_of_area(link, area, margin_nm) for link in chain.links)


def _areas(
    query: Query, fleet: Fleet, recorded: Sequence[str], applied: Applied, now: int
) -> list[tuple[payloads.CooperativeZone, bool]]:
    """SB-0673, SB-5612, SB-0671: each area, current or superseded, that reaches in, whole, until its end time."""
    found = []
    for area in fleet.areas:
        if area.operator not in recorded or now > area.ends_at or not _asked_for_area(query, area):
            continue
        reach = area_reach(query.wildcard, applied.live, applied.chains, area)
        if reach != APART:
            found.append((area, reach != INSIDE))
    return found


def select(query: Query, fleet: Fleet, recorded: Sequence[str], applied: Applied, now: int) -> Selected:
    """SB-0613, SB-0679: positions and cooperative zones only as asked, and at most 2,000 flights."""
    flights = _flights(query, fleet, recorded, applied) if query.positions else []
    areas = _areas(query, fleet, recorded, applied, now) if query.cooperative_zones else []
    kept = flights[: params.MAX_FLIGHTS]
    return Selected(tuple(kept), len(flights) - len(kept), tuple(areas))
