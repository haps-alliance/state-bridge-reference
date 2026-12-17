"""The area applied (SB-0656 to SB-0669): what each chain allows after the cut, and each request item's status.

No intersection of two shapes is ever built: everything is an inside test or an intersects test (decision 0026).

A data client reruns the same rule on an answer (SB-5609): it calls the tests below with a margin, its tolerance
(P-30), which takes every shape that far outward, or inward when the margin is negative. The OIS gives none.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from .. import authz, geo, payloads
from ..maps import BoundaryMap
from ..trust import Trust
from .errors import Refused
from .gates import Item, Query

POSITIONS = "positions"
IDENTIFICATION = "identification"
KEPT, PARTIAL, DROPPED = "kept", "partial", "dropped"
CAPPED, OUTSIDE = "capped", "outside-authorization"

_ATS = "ats"
INSIDE, MEETS, APART = 2, 1, 0


@dataclass(frozen=True)
class LinkArea:
    """What one link of a chain allows, as shapes."""

    regions: Mapping[str, tuple[payloads.Polygon, ...]]  # the regions it names that count, each with its shape
    polygons: tuple[payloads.Polygon, ...]
    bounds: tuple[payloads.Polygon, ...] | None  # the shapes its polygons count inside (SB-5617); None: no cut
    grant: authz.Grant

    def holds(self, point: payloads.Point, margin_nm: float = 0.0) -> bool:
        """SB-0663: the point lies inside a region of the link, or inside a polygon of it where that counts;
        SB-0694: with a margin, each of those shapes taken that far outward."""
        if any(geo.near(point, shape, margin_nm) for shapes in self.regions.values() for shape in shapes):
            return True
        if not any(geo.near(point, drawn, margin_nm) for drawn in self.polygons):
            return False
        return self.bounds is None or any(geo.near(point, bound, margin_nm) for bound in self.bounds)

    def _reach(self, shape: payloads.Polygon, test, with_regions: bool) -> bool:  # noqa: ANN001 - a geo test
        """The shape passes the test against one shape of the link: a region's, or a polygon within the cut."""
        if with_regions and any(test(shape, own) for shapes in self.regions.values() for own in shapes):
            return True
        if not any(test(shape, drawn) for drawn in self.polygons):
            return False
        return self.bounds is None or any(test(shape, bound) for bound in self.bounds)

    def reach(self, shape: payloads.Polygon, with_regions: bool = True, margin_nm: float = 0.0) -> int:
        """Whether a shape lies inside one shape of the link, intersects one, or neither (decision 0026).

        With a margin the link's shapes are taken that far outward (SB-5606) or, when it is negative, inward
        (SB-0696); taken inward, a shape that lies inside one is not told from one that intersects it.
        """
        if margin_nm >= 0.0 and self._reach(shape, geo.within, with_regions):
            return INSIDE

        def meets(first: payloads.Polygon, second: payloads.Polygon) -> bool:
            return geo.meets(first, second, margin_nm)

        return MEETS if self._reach(shape, meets, with_regions) else APART

    @property
    def empty(self) -> bool:
        """Nothing of the link is left: no region that counts, and no polygon that reaches into the cut."""
        if self.regions:
            return False
        if self.bounds is None:
            return not self.polygons
        return not any(geo.intersects(drawn, bound) for drawn in self.polygons for bound in self.bounds)


@dataclass(frozen=True)
class ChainArea:
    """One valid chain that grants the scope the query needs, with what it allows (SB-0666, SB-0716)."""

    chain: authz.Chain
    version: str | None  # the boundary-map version it is evaluated in (SB-0667)
    regions: tuple[str, ...]  # the regions every link grants by name, after the cut
    capped: tuple[str, ...]  # the regions the cut removed (SB-0657)
    beyond: tuple[str, ...]  # the regions the delegation names that its credential does not (SB-0669)
    links: tuple[LinkArea, ...]  # after the cut
    uncut: tuple[LinkArea, ...]  # as the links read without the cut, for a dropped item's sub-reason

    @property
    def root(self) -> str:
        """SB-0678: the `jti` of the chain's root credential."""
        return self.chain.credential.jti  # type: ignore[return-value]


@dataclass(frozen=True)
class Applied:
    """The area applied: each request item's status, and each chain answered for."""

    statuses: tuple[tuple[Item, str, str | None], ...]  # item, status, and the sub-reason when dropped
    chains: tuple[ChainArea, ...]

    @property
    def live(self) -> tuple[Item, ...]:
        """The request items kept or partly outside."""
        return tuple(item for item, status, _reason in self.statuses if status != DROPPED)


def _granted(trust: Trust, chain: authz.Chain, file: BoundaryMap, scope: str) -> frozenset[str]:
    """SB-0325, SB-0657, SB-0716: the statement's regions the file assigns to its state, basis ats, whose cap,
    if any, grants the scope the query needs."""
    statement = trust.statement(chain.authority)
    entries = statement.claims.get("regions") if statement is not None else None
    found = set()
    for entry in entries if isinstance(entries, list) else []:
        region = payloads.region_code(entry["region"])
        cap = entry.get("cap")
        ours = entry.get("basis") == _ATS and file.assignment.get(region) == chain.state
        if ours and (cap is None or scope in cap):
            found.add(region)
    return frozenset(found)


def _link_area(grant: authz.Grant, file: BoundaryMap | None, granted: frozenset[str] | None) -> LinkArea:
    """One link's shapes in the chain's version; with a cut, only the regions granted and inside their shapes."""
    shapes = file.shapes if file is not None else {}
    regions = {code: shapes[code] for code in grant.regions if code in shapes and (granted is None or code in granted)}
    if granted is None:
        return LinkArea(regions, grant.polygons, None, grant)
    bounds = tuple(shape for code in sorted(granted) for shape in shapes.get(code, ()))
    return LinkArea(regions, grant.polygons, bounds, grant)


def chain_area(trust: Trust, chain: authz.Chain, asked: str | None, scope: str = POSITIONS) -> ChainArea:
    """SB-0657, SB-5617, SB-0667, SB-0669, SB-0716: one chain cut to its authority's statement, for one scope, in
    its one version: the request's when the statement pins it, else the statement's current one, no older pin;
    the current one alone when the query names none."""
    file = trust.chain_map(chain.authority, asked)
    granted = _granted(trust, chain, file, scope) if file is not None else frozenset()
    first = chain.grants[0]
    by_name = [code for code in first.regions if all(code in grant.regions for grant in chain.grants)]
    beyond = [code for grant in chain.grants[1:] for code in grant.regions if code not in first.regions]
    return ChainArea(
        chain=chain,
        version=file.version if file is not None else None,
        regions=tuple(code for code in by_name if code in granted),
        capped=tuple(code for code in by_name if code not in granted),
        beyond=tuple(beyond),
        links=tuple(_link_area(grant, file, granted) for grant in chain.grants),
        uncut=tuple(_link_area(grant, file, None) for grant in chain.grants),
    )


def _reach_of(item: Item, link: LinkArea, margin_nm: float) -> int:
    """How one request item sits in one link: a named region by name first, else by its shape (decision 0026)."""
    if item.region is not None and item.region in link.regions:
        return INSIDE
    by_shape = item.region is None  # a named region is never tested against a chain's other named regions
    parts = [link.reach(shape, with_regions=by_shape, margin_nm=margin_nm) for shape in item.shapes]
    if all(part == INSIDE for part in parts):
        return INSIDE
    return MEETS if any(part != APART for part in parts) else APART


def classified(item: Item, chains: Sequence[tuple[LinkArea, ...]], margin_nm: float = 0.0) -> str:
    """SB-0659: kept, partly outside or dropped, by the chain that serves the item best; SB-0696: with a negative
    margin, as a data client classifies an item the answer dropped, every shape taken that far inward."""
    best = APART
    for links in chains:
        best = max(best, min(_reach_of(item, link, margin_nm) for link in links))
    return {INSIDE: KEPT, MEETS: PARTIAL, APART: DROPPED}[best]


def _classify(item: Item, chains: Sequence[ChainArea]) -> tuple[Item, str, str | None]:
    """SB-0659, SB-0660: an item's status; when dropped, `capped` if it would not be without the cut."""
    status = classified(item, [chain.links for chain in chains])
    if status != DROPPED:
        return item, status, None
    uncut = classified(item, [chain.uncut for chain in chains])
    return item, DROPPED, CAPPED if uncut != DROPPED else OUTSIDE


def apply(trust: Trust, query: Query, valid: Sequence[authz.Chain]) -> Applied:
    """SB-0656, SB-0659, SB-0661: the area applied, or the refusal when no scope or nothing of the area is left."""
    granting = [chain for chain in valid if POSITIONS in chain.scopes]
    if not granting:
        raise Refused(None, "scope-not-granted", signed=True)
    chains = tuple(chain_area(trust, chain, query.boundary_map) for chain in granting)
    statuses = tuple(_classify(item, chains) for item in query.items)
    if query.wildcard:
        nothing_left = all(any(link.empty for link in chain.links) for chain in chains)
    else:
        nothing_left = all(status == DROPPED for _item, status, _reason in statuses)
    if nothing_left:
        raise Refused(None, "area-outside-scope", signed=True)
    return Applied(statuses, chains)
