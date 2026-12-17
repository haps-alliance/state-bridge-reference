"""The area tests shared by the OIS and the client: chains, links, items, flights and cooperative zones.

A named region is its own shape from the boundary-map file, with no buffer (decision 0056); polygons are taken as drawn, and a chain's
polygon counts only where it is also inside the own shapes of its authority's current regions: every test below adds that
cut (Chain.all_shape_sets, Chain.pseudo_shapes; decision 0055, point 6). A chain's links are compared with a request item
one by one, and no intersection is ever built (decision 0026).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from .. import geometry, payloads

Poly = list[tuple[float, float]]
Inside = Callable[[Poly, tuple[float, float]], bool]


def exact_inside(poly: Poly, point) -> bool:
    return geometry.contains(poly, point)


def tolerant_inside(tol_nm: float) -> Inside:
    return lambda poly, point: geometry.within_nm(poly, point, tol_nm)


def read_shapes(entries: list[dict]) -> list[Poly]:
    return [payloads.read_polygon(e) for e in entries]


class BoundaryMap:
    def __init__(self, obj: dict):
        self.regions = {r["region"]: r for r in obj["regions"]}

    def state_of(self, code: str) -> str | None:
        """The code of the state the map assigns the region to (decision 0044), or None."""
        r = self.regions.get(code)
        return r.get("state") if r else None

    def shapes(self, code: str) -> list[Poly]:
        r = self.regions.get(code)
        return read_shapes(r["shape"]) if r else []


def chain_version(pins: list[str], requested: str | None) -> str:
    """The boundary-map version a chain is evaluated in: the request's when the credential authority's
    statement pins it (at the hash the receiver configured, in pins), else the statement's current one
    (decisions 0006, 0028, 0044)."""
    return requested if requested in pins else pins[0]


def usable_regions(authority: dict, bmap: BoundaryMap, code: str) -> list[str]:
    """The authority statement's regions with the basis ats that the boundary map, in the version the chain
    is evaluated in, assigns to the authority's state (code), and whose cap, if any, includes positions
    (decision 0044, SB-0325)."""
    return [r["region"] for r in authority["regions"]
            if r.get("basis") == "ats" and bmap.state_of(r["region"]) == code and ("cap" not in r or "positions" in r["cap"])]


@dataclass
class Link:
    index: int  # position in the request's authorizations
    claims: dict
    names: list[str]
    polygons: list[Poly]
    vertical: tuple[float, float] | None
    operators: list[str] | None
    limit_error: bool = False

    @classmethod
    def of(cls, index: int, claims: dict) -> "Link":
        airspace = claims["airspace"]
        vertical, error = None, False
        if "vertical" in claims:
            try:
                vertical = payloads.read_vertical(claims["vertical"])
            except payloads.PayloadError:
                error = True
        return cls(index, claims, list(airspace.get("regions", [])), read_shapes(airspace.get("polygons", [])),
                   vertical, claims.get("operators"), error)


@dataclass
class Chain:
    links: list[Link]
    authority: dict  # the authority statement of the credential's issuer
    usable: list[str]
    bmap: BoundaryMap
    by_name: list[str] = field(default_factory=list)
    capped: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        common = [r for r in self.links[0].names if all(r in link.names for link in self.links[1:])]
        self.by_name = [r for r in common if r in self.usable]
        self.capped = [r for r in common if r not in self.usable]

    @property
    def credential(self) -> Link:
        return self.links[0]

    def link_names(self, link: Link, cut: bool) -> list[str]:
        return [r for r in link.names if r in self.usable] if cut else list(link.names)

    def link_shapes(self, link: Link, cut: bool = True) -> list[Poly]:
        shapes: list[Poly] = []
        for code in self.link_names(link, cut):
            shapes.extend(self.bmap.shapes(code))
        return shapes + link.polygons

    def pseudo_shapes(self) -> list[Poly]:
        shapes: list[Poly] = []
        for code in self.usable:
            shapes.extend(self.bmap.shapes(code))
        return shapes

    def all_shape_sets(self) -> list[list[Poly]]:
        """The shapes of every link, then those of the authority cut."""
        return [self.link_shapes(link) for link in self.links] + [self.pseudo_shapes()]


@dataclass
class Item:
    index: int
    region: str | None
    shapes: list[Poly]  # the own shape of a region, or the polygon as drawn


def _relation(item: Item, chain: Chain, cut: bool) -> tuple[bool, bool]:
    """(inside every link and the cut, meets every link and the cut)."""
    inside = meets = True
    for link in chain.links:
        if item.region is not None and item.region in chain.link_names(link, cut):
            i = m = True
        elif item.region is not None:
            i, m = _against(item.shapes, link.polygons)
        else:
            i, m = _against(item.shapes, chain.link_shapes(link, cut))
        inside, meets = inside and i, meets and m
    if cut:
        if item.region is not None:
            i = m = item.region in chain.usable
        else:
            i, m = _against(item.shapes, chain.pseudo_shapes())
        inside, meets = inside and i, meets and m
    return inside, meets


def _against(item_shapes: list[Poly], shapes: list[Poly]) -> tuple[bool, bool]:
    inside = bool(item_shapes) and all(any(geometry.polygon_inside(p, s) for s in shapes) for p in item_shapes)
    meets = any(geometry.polygons_meet(p, s) for p in item_shapes for s in shapes)
    return inside, meets


def classify(item: Item, chains: list[Chain], cut: bool = True) -> str | None:
    """kept, partial or None (dropped), as decision 0026 defines."""
    relations = [_relation(item, chain, cut) for chain in chains]
    if any(i for i, _ in relations):
        return "kept"
    if any(m for _, m in relations):
        return "partial"
    return None


def passes_limits(chain: Chain, view: payloads.PositionView) -> bool:
    """Vertical and operator limits of every link that carries one, tested on the position: either of its two altitudes
    within a vertical limit is enough (decision 0061)."""
    for link in chain.links:
        if link.limit_error:
            return False
        if link.operators is not None and view.operator_id not in link.operators:
            return False
        if link.vertical is not None and not payloads.position_within(view, *link.vertical):
            return False
    return True


def flight_chains(chains: list[Chain], view: payloads.PositionView, inside: Inside) -> list[Chain]:
    """The chains a flight passes: inside a shape of every link and of the cut, within the limits."""
    point = (view.lat, view.lng)
    result = []
    for chain in chains:
        if not all(any(inside(s, point) for s in shapes) for shapes in chain.all_shape_sets()):
            continue
        if passes_limits(chain, view):
            result.append(chain)
    return result


def area_chains(chains: list[Chain], area: payloads.AreaView) -> list[Chain]:
    """The chains a cooperative zone passes: it meets a shape of every link and of the cut, within the limits."""
    result = []
    for chain in chains:
        if not all(any(geometry.polygons_meet(area.outline, s) for s in shapes) for shapes in chain.all_shape_sets()):
            continue
        ok = True
        for link in chain.links:
            if link.limit_error:
                ok = False
            if link.operators is not None and area.operator_id not in link.operators:
                ok = False
            if link.vertical is not None and not payloads.area_within(area, *link.vertical):
                ok = False
        if ok:
            result.append(chain)
    return result


def area_inside_chain(chains: list[Chain], area: payloads.AreaView) -> bool:
    return any(all(any(geometry.polygon_inside(area.outline, s) for s in shapes) for shapes in c.all_shape_sets())
               for c in chains)
