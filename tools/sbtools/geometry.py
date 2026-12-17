"""Shapes on the sphere: great-circle polygons, the inside being the side of smaller area (SB-0662).

Points are (lat, lng) in degrees; WGS-84 is treated as a sphere of radius 6,371,008.8 m. Tests of inside
and crossing run in a gnomonic projection centred among the shapes compared, where great-circle arcs are
straight segments, so the planar tests are exact. Distances are computed on the sphere. A limit of this test
tool, fine for V0's test data: shapes must lie within one hemisphere of their centre.
"""
from __future__ import annotations

import math
from functools import lru_cache

R_M = 6_371_008.8
M_PER_NM = 1852.0

Point = tuple[float, float]


class GeometryError(ValueError):
    """A shape this test tool cannot handle (not within one hemisphere)."""


@lru_cache(maxsize=None)
def _unit(lat: float, lng: float) -> tuple[float, float, float]:
    phi, lam = math.radians(lat), math.radians(lng)
    return (math.cos(phi) * math.cos(lam), math.cos(phi) * math.sin(lam), math.sin(phi))


def _dot(a, b):
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]


def _cross3(a, b):
    return (a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0])


def _norm(a):
    return math.sqrt(_dot(a, a))


def _scale(a, k):
    return (a[0] * k, a[1] * k, a[2] * k)


def _center(vectors):
    s = (sum(v[0] for v in vectors), sum(v[1] for v in vectors), sum(v[2] for v in vectors))
    n = _norm(s)
    if n < 1e-9:
        raise GeometryError("shapes have no common hemisphere")
    return _scale(s, 1 / n)


class _Projection:
    """Gnomonic projection onto the plane tangent at the centre."""

    def __init__(self, center):
        self.c = center
        helper = (0.0, 0.0, 1.0) if abs(center[2]) < 0.9 else (1.0, 0.0, 0.0)
        e1 = _cross3(helper, center)
        self.e1 = _scale(e1, 1 / _norm(e1))
        self.e2 = _cross3(center, self.e1)

    def project(self, v):
        d = _dot(v, self.c)
        if d <= 1e-9:
            raise GeometryError("shape not within the hemisphere of its centre")
        return (_dot(v, self.e1) / d, _dot(v, self.e2) / d)


def _planar(shapes: list[list[Point]], extra: list[Point] = ()):
    vectors = [_unit(*v) for shape in shapes for v in shape] + [_unit(*p) for p in extra]
    proj = _Projection(_center(vectors))
    return proj, [[proj.project(_unit(*v)) for v in shape] for shape in shapes]


def _cross(o, a, b):
    return (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0])


def _winding(q, poly) -> int:
    wn = 0
    n = len(poly)
    for i in range(n):
        a, b = poly[i], poly[(i + 1) % n]
        if a[1] <= q[1]:
            if b[1] > q[1] and _cross(a, b, q) > 0:
                wn += 1
        elif b[1] <= q[1] and _cross(a, b, q) < 0:
            wn -= 1
    return wn


def _segments_cross(p1, p2, p3, p4) -> bool:
    d1, d2 = _cross(p3, p4, p1), _cross(p3, p4, p2)
    d3, d4 = _cross(p1, p2, p3), _cross(p1, p2, p4)
    return d1 * d2 < 0 and d3 * d4 < 0


def _edges(poly):
    return [(poly[i], poly[(i + 1) % len(poly)]) for i in range(len(poly))]


def _any_cross(pa, pb) -> bool:
    return any(_segments_cross(a1, a2, b1, b2) for a1, a2 in _edges(pa) for b1, b2 in _edges(pb))


def valid_polygon(vertices, crossing: bool = True) -> str | None:
    """None when valid; else too-few, closed, repeated-vertex or crossing-edges.

    crossing=False runs only the cheap checks, as gate 2 does before the sender is known
    (decision 0030); the crossing-edge test waits until after gate 6."""
    vs = [tuple(v) for v in vertices]
    if len(vs) < 3:
        return "too-few"
    if vs[0] == vs[-1]:
        return "closed"
    if len(set(vs)) != len(vs):
        return "repeated-vertex"
    if not crossing:
        return None
    _, (poly,) = _planar([vs])
    edges = _edges(poly)
    n = len(edges)
    for i in range(n):
        for j in range(i + 2, n):
            if i == 0 and j == n - 1:
                continue  # adjacent through the closing edge
            if _segments_cross(*edges[i], *edges[j]):
                return "crossing-edges"
    return None


def contains(polygon, point) -> bool:
    """Whether the point lies inside the polygon, the inside being the side of smaller area."""
    poly = [tuple(v) for v in polygon]
    point = tuple(point)
    # A point at or beyond 90 degrees from the polygon's centre cannot be inside it.
    own = _center([_unit(*v) for v in poly])
    if _dot(_unit(*point), own) <= 1e-9:
        return False
    proj, (pp,) = _planar([poly], [point])
    q = proj.project(_unit(*point))
    return _winding(q, pp) != 0


def _arc_distance(p, a, b) -> float:
    def angle(u, v):
        return math.atan2(_norm(_cross3(u, v)), _dot(u, v))

    n = _cross3(a, b)
    nn = _norm(n)
    if nn < 1e-15:
        return min(angle(p, a), angle(p, b))
    n = _scale(n, 1 / nn)
    t = _dot(p, n)
    f = (p[0] - t * n[0], p[1] - t * n[1], p[2] - t * n[2])
    fn = _norm(f)
    if fn > 1e-15:
        f = _scale(f, 1 / fn)
        if _dot(_cross3(a, f), n) >= 0 and _dot(_cross3(f, b), n) >= 0:
            return math.asin(min(1.0, abs(t)))
    return min(angle(p, a), angle(p, b))


def distance_nm(point, polygon) -> float:
    """The shortest great-circle distance from the point to the polygon's boundary, in nautical miles."""
    p = _unit(*point)
    vs = [_unit(*v) for v in polygon]
    best = min(_arc_distance(p, vs[i], vs[(i + 1) % len(vs)]) for i in range(len(vs)))
    return best * R_M / M_PER_NM


def within_nm(polygon, point, tol_nm: float) -> bool:
    """Inside the polygon, or at most tol_nm from its boundary."""
    return contains(polygon, point) or distance_nm(point, polygon) <= tol_nm


def polygon_inside(a, b) -> bool:
    """Every vertex of a is inside b and no edge of a crosses an edge of b."""
    a, b = [tuple(v) for v in a], [tuple(v) for v in b]
    _, (pa, pb) = _planar([a, b])
    if not all(_winding(q, pb) != 0 for q in pa):
        return False
    return not _any_cross(pa, pb)


def polygons_meet(a, b) -> bool:
    """A vertex of either is inside the other, or two edges cross."""
    a, b = [tuple(v) for v in a], [tuple(v) for v in b]
    _, (pa, pb) = _planar([a, b])
    if any(_winding(q, pb) != 0 for q in pa) or any(_winding(q, pa) != 0 for q in pb):
        return True
    return _any_cross(pa, pb)
