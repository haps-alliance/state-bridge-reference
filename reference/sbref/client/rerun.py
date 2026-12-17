"""The data client's rerun of an area answer's content (SB-0693 to SB-0696, SB-5606, SB-5609 to SB-5611).

The client rebuilds each chain the answer states from the authorizations it carried, cuts it to the statement it
holds of the chain's own authority, in the boundary-map version the chain names, and applies the area rule the OIS
applies, the same code, with a tolerance of 0.25 NM (P-30): outward of each shape for a flight or a cooperative
area returned, inward for a request item dropped. What fails is dropped as an anomaly.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from .. import authz, geo, params, payloads
from ..ois import area as areas
from ..ois import selection
from ..ois.area import ChainArea
from ..ois.gates import WILDCARD, Item
from ..trust import LIST_KINDS, Trust
from .state import ClientState

# Why a flight, a cooperative zone or a request item is an anomaly: the words of the client's own log.
OPERATOR, AREA, CREDENTIALS, PAYLOAD, AREA_APPLIED, DROPPED = (
    "operator",
    "area",
    "credentials",
    "payload",
    "area-applied",
    "dropped",
)

_STATEMENT, _CLIENTS, _ENTITY_CLIENTS, _REVOCATIONS = LIST_KINDS
POSITIONS = "positions"  # the scope a chain must grant for the rerun to count it (SB-5611)


@dataclass(frozen=True)
class Rerun:
    """What the rerun of an area answer finds."""

    flights: tuple[tuple[payloads.Position, tuple[str, ...]], ...]  # each flight kept, with its credential tags
    areas: tuple[tuple[payloads.CooperativeZone, bool], ...]  # each area kept, with whether it extends beyond
    anomalies: tuple[Mapping[str, object], ...]  # each naming a flight, a cooperative zone or a request item
    read: frozenset[tuple[str, str]]  # the lists the rerun of the chains read, by issuer and kind (SB-5620)


def _in_date(chain: authz.Rebuilt, at: int) -> bool:
    """SB-5611: every link of the chain is in date at the time given, with the leeway of P-01 on `nbf` and `exp`
    that SB-0153 allows."""
    for link in (link for link in (chain.credential, chain.delegation) if link is not None):
        claims: Mapping[str, int] = link.claims  # type: ignore[assignment]
        if at < claims["nbf"] - params.CLOCK_WINDOW_S or at > claims["exp"] + params.CLOCK_WINDOW_S:
            return False
    return True


def chains_of(
    trust: Trust,
    state: ClientState,
    authorizations: Sequence[str],
    stated: Sequence[Mapping[str, object]],
    answered_at: int,
) -> tuple[list[ChainArea], frozenset[tuple[str, str]], list[dict[str, object]]]:
    """SB-5609 to SB-5611, SB-0696: each chain the answer states that counts in the rerun, cut to its authority's
    statement in the version it names, the lists read for it, and the anomalies of `area_applied`: a chain whose
    authorizations the request did not carry, or that form no chain, named by its position there.

    A chain counts for nothing when its authority's statement does not pin its version at a hash the client
    configured (SB-5610), when its state does not list the client or the client's certificate fails that listing
    (SB-5611), when a link does not grant `positions` or when a link is not in date at the answer's `iat` (SB-5611).
    """
    carried = {chain.jtis: chain for chain in authz.rebuild(authorizations, state.own_id)}
    found: list[ChainArea] = []
    read: set[tuple[str, str]] = set()
    anomalies: list[dict[str, object]] = []
    for position, entry in enumerate(stated):
        chain = carried.get(tuple(entry["authorizations"]))  # type: ignore[arg-type]
        if chain is None:
            anomalies.append({"chain": position, "reason": AREA_APPLIED})
            continue
        read |= {(chain.authority, _STATEMENT), (chain.authority, _CLIENTS), (chain.entity, _ENTITY_CLIENTS)}
        version: str = entry["boundary_map"]  # type: ignore[assignment]
        if version not in trust.pins(chain.authority):
            continue
        if not all(POSITIONS in grant.scopes for grant in chain.grants) or not _in_date(chain, answered_at):
            continue
        counted = authz.count(chain, state.own_id, state.x5c, trust)
        if counted is not None:
            found.append(areas.chain_area(trust, counted, version))
    return found, frozenset(read), anomalies


def items_of(trust: Trust, asked: Mapping[str, object]) -> tuple[Item, ...]:
    """SB-0610: the items of the client's own request: a named region as its shape in the request's version, a
    polygon as drawn; a region the client holds no shape for has none."""
    if asked["areas"] == WILDCARD:
        return ()
    version = asked.get("boundary_map")
    file = trust.file(version) if isinstance(version, str) else None
    found = []
    for index, area in enumerate(asked["areas"]):  # type: ignore[arg-type]
        if "region" in area:
            region = payloads.region_code(area["region"])
            found.append(Item(index, region, file.shapes.get(region, ()) if file is not None else ()))
        else:
            found.append(Item(index, None, (payloads.polygon(area["polygon"]),)))
    return tuple(found)


def _would_keep(item: Item, chains: Sequence[ChainArea]) -> bool:
    """SB-0696: classified as the OIS classifies it (SB-0659), every shape taken 0.25 NM (P-30) inward, the item
    is kept or partly outside; a region by the regions a chain grants by name, whatever the margin."""
    if not item.shapes:
        return any(all(item.region in link.regions for link in chain.links) for chain in chains)
    return areas.classified(item, [chain.links for chain in chains], -params.TOLERANCE_NM) != areas.DROPPED


def _stated_items(
    items: Sequence[Item], stated: Sequence[Mapping[str, object]], chains: Sequence[ChainArea]
) -> tuple[list[Item], list[dict[str, object]]]:
    """SB-0696: the request items the answer keeps or finds partly outside, and the anomalies of `area_applied`:
    an entry that names no item of the request, an item of the request that no entry names, and an item dropped
    that the rerun would not drop. An item no entry names is neither kept nor dropped: nothing is known of it."""
    asked = {item.index: item for item in items}
    live: list[Item] = []
    anomalies: list[dict[str, object]] = []
    named: set[int] = set()
    for entry in stated:
        item = asked.get(entry["index"])  # type: ignore[arg-type]
        if item is None:
            anomalies.append({"item": entry["index"], "reason": AREA_APPLIED})
            continue
        named.add(item.index)
        if entry["status"] != areas.DROPPED:
            live.append(item)
        elif _would_keep(item, chains):
            anomalies.append({"item": item.index, "reason": DROPPED})
    anomalies += [{"item": item.index, "reason": AREA_APPLIED} for item in items if item.index not in named]
    return live, anomalies


def _flight_fails(
    entry: Mapping[str, object],
    position: payloads.Position,
    recorded: Sequence[str],
    accepted: frozenset[str],
    band: payloads.VerticalLimits | None,
    wildcard: bool,
    live: Sequence[Item],
    chains: Sequence[ChainArea],
) -> str | None:
    """SB-0693, SB-0694: why a flight returned is an anomaly, or None: its operator, its credential tags, then
    the request's altitude band, as SB-0612 has a flight pass it, with no tolerance, then the area tests of SB-0663
    and SB-0664, within 0.25 NM (P-30) outward of each shape, through a chain it is tagged with."""
    margin = params.TOLERANCE_NM
    if position.operator not in recorded:
        return OPERATOR
    if not set(entry["credentials"]) <= accepted:  # type: ignore[call-overload]
        return CREDENTIALS
    if band is not None and not any(band.holds(altitude) for altitude in position.altitudes):
        return AREA
    if not wildcard and not selection.in_items(position.point, live, margin):
        return AREA
    tagged = selection.tagged(chains, entry["credentials"])  # type: ignore[arg-type]  # SB-0694, as SB-0743
    if not any(selection.chain_takes_flight(chain, position, margin) for chain in tagged):
        return AREA
    return None


def _area_fails(
    area: payloads.CooperativeZone,
    recorded: Sequence[str],
    band: payloads.VerticalLimits | None,
    wildcard: bool,
    live: Sequence[Item],
    chains: Sequence[ChainArea],
    answered_at: int,
) -> str | None:
    """SB-0695, SB-0693, SB-5606: why a cooperative zone returned is an anomaly, or None: an outline that is not a
    polygon, its operator, an end time past at the answer's `iat`, then the tests of SB-0673 and SB-0674, an
    intersection within 0.25 NM (P-30) outward of each shape, the chain's limits and the request's altitude band."""
    if geo.edges_cross(area.outline) or geo.repeated_vertex(area.outline):
        return PAYLOAD  # SB-0695, SB-0662
    if area.operator not in recorded:
        return OPERATOR
    if answered_at > area.ends_at:
        return AREA  # SB-5606, SB-5612
    if band is not None and not band.meets(area.floor_m, area.ceiling_m):
        return AREA
    if selection.area_reach(wildcard, live, chains, area, params.TOLERANCE_NM) == areas.APART:
        return AREA
    return None


def area_answer(
    trust: Trust,
    state: ClientState,
    request: Mapping[str, object],
    answer: Mapping[str, object],
    recorded: Sequence[str],
) -> Rerun:
    """SB-0693 to SB-0696, SB-5606, SB-5609 to SB-5611: the content of an area answer, rerun; `recorded` holds the
    operators of the client's latest receipt to the OIS."""
    asked: Mapping[str, object] = request["query"]  # type: ignore[assignment]
    applied: Mapping[str, list] = answer["area_applied"]  # type: ignore[assignment]
    answered_at: int = answer["iat"]  # type: ignore[assignment]
    chains, read, anomalies = chains_of(
        trust, state, request["authorizations"], applied["chains"], answered_at  # type: ignore[arg-type]
    )
    wildcard = asked["areas"] == WILDCARD
    live, item_anomalies = _stated_items(items_of(trust, asked), applied["items"], chains)
    anomalies += item_anomalies
    accepted = frozenset(entry["jti"] for entry in answer["accepted"])  # type: ignore[attr-defined]
    band = payloads.vertical_limits(asked["vertical"]) if "vertical" in asked else None
    flights, kept_areas = [], []
    for entry in answer.get("flights", ()):  # type: ignore[attr-defined]
        try:
            position = payloads.position(entry["position"])
        except payloads.PayloadError:  # SB-0695
            anomalies.append({"flight": payloads.flight_named(entry["position"]), "reason": PAYLOAD})
            continue
        why = _flight_fails(entry, position, recorded, accepted, band, wildcard, live, chains)
        if why is None:
            flights.append((position, tuple(entry["credentials"])))
        else:
            anomalies.append({"flight": position.flight, "reason": why})
    for entry in answer.get("cooperative_zones", ()):  # type: ignore[attr-defined]
        try:
            area = payloads.cooperative_zone(entry["zone"])
        except payloads.PayloadError:  # SB-0695
            anomalies.append({"zone": payloads.area_named(entry["zone"]), "reason": PAYLOAD})
            continue
        why = _area_fails(area, recorded, band, wildcard, live, chains, answered_at)
        if why is None:
            kept_areas.append((area, entry["extends_beyond"]))
        else:
            anomalies.append({"zone": area.area, "reason": why})
    return Rerun(tuple(flights), tuple(kept_areas), tuple(anomalies), read)
