"""SB-0662: polygons on the sphere, their edges great-circle arcs, the inside being the side of smaller area.

Pure functions on (latitude, longitude) pairs in degrees. No geometry library.

Method. Every point becomes a unit vector, so no test treats a pole or the 180th meridian apart.

- An edge is the shorter great-circle arc between two successive vertices; the last vertex joins the first.
- Which side is the inside. Walking the vertices in order, the left turns less the right turns come to one full
  turn less the area on the walker's left (the Gauss-Bonnet theorem on the unit sphere). When that sum is positive
  the left side is the smaller one, and the inside; otherwise the right side is. The winding is therefore read and
  never trusted.
- A point inside a polygon. The edges, seen from the point, turn around it by one full turn when the polygon
  separates the point from its antipode, and by none when it does not. The point is inside when they turn once, in
  the direction that puts the point on the inside as found above. A point on an edge or on a vertex is inside.
- Two arcs cross when the line where their two great circles meet passes through both. Two edges of one polygon
  cross when they share a point other than the vertex that successive edges share.
- Shapes are closed (SB-0662). Two polygons intersect when they have a point in common: two edges that meet,
  crossing or touching, a vertex or the middle of an edge of one inside the other or on its edge, or a point of the
  interior of one strictly inside the other. Two polygons that only touch, along an edge or at a vertex,
  intersect.
- One polygon lies inside another when its vertices and the middles of its edges are inside the other or on its
  edge, no two edges cross properly, and no vertex of the other is strictly inside it.

Limits.

- The inside of a polygon must hold no two antipodal points: any polygon that fits in a hemisphere qualifies. A
  larger one is outside what these tests answer for.
- An edge between two antipodal vertices has no single arc; it is read as no edge at all. A polygon that cuts the
  sphere in two equal halves has no smaller side; its right side is taken.
- A point at the antipode of a vertex is not handled apart.
- Vertices on an edge: nearness is judged within 1e-9 radian, about 6 mm on the ground. A vertex of one polygon
  lying on an edge of another is a touch, not a crossing, and the tests of intersection and of lying inside then
  rest on the vertices, the middles of edges and one interior point; a shape built to pass through several
  vertices of another may be misjudged.
- Distances are on a sphere of the mean radius of WGS-84, one nautical mile being 1,852 m.

A margin (P-30). A data client reruns the same tests with every shape taken a margin outward, or inward, and still
no shape is built: a point is within a margin of a polygon when it lies no further than that from it; a polygon
meets another taken outward when the gap between the two is no wider than the margin; and it meets another taken
inward when some point they share lies at least the margin away from the other's edge. For that last test the
points that can decide are few: the first polygon's vertices, the points where its edges cross the lines drawn the
margin away from the other's edges and vertices, and the points where two of those lines cross. The region left of
the other polygon, once the margin is taken off, has a corner at one of them whenever it reaches into the first.
The test takes a time that grows with the square of the second polygon's vertices.
"""

from __future__ import annotations

import math
from collections.abc import Iterator
from functools import lru_cache

Point = tuple[float, float]  # latitude, longitude, in degrees
Polygon = tuple[Point, ...]
_Vector = tuple[float, float, float]

_NEAR = 1e-9  # radian
_MEAN_RADIUS_M = 6371008.8
_NAUTICAL_MILE_M = 1852.0
_NONE, _TOUCH, _PROPER = 0, 1, 2


def _vector(point: Point) -> _Vector:
    """The unit vector of a latitude and longitude."""
    lat, lng = math.radians(point[0]), math.radians(point[1])
    return (math.cos(lat) * math.cos(lng), math.cos(lat) * math.sin(lng), math.sin(lat))


def _cross(a: _Vector, b: _Vector) -> _Vector:
    return (a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0])


def _dot(a: _Vector, b: _Vector) -> float:
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]


def _length(a: _Vector) -> float:
    return math.sqrt(_dot(a, a))


def _unit(a: _Vector) -> _Vector | None:
    """The vector scaled to length one; None for a vector too short to have a direction."""
    size = _length(a)
    return None if size < 1e-15 else (a[0] / size, a[1] / size, a[2] / size)


def _angle(a: _Vector, b: _Vector) -> float:
    """The angle between two unit vectors, in radians."""
    return math.atan2(_length(_cross(a, b)), _dot(a, b))


@lru_cache(maxsize=8192)
def _ring(polygon: Polygon) -> tuple[tuple[_Vector, ...], bool]:
    """A polygon's vertices as unit vectors, and whether its inside is on the left of its vertices' order."""
    vectors = tuple(_vector(point) for point in polygon)
    turns = 0.0
    for i, b in enumerate(vectors):
        a, c = vectors[i - 1], vectors[(i + 1) % len(vectors)]
        first, second = _cross(a, b), _cross(b, c)
        turns += math.atan2(_dot(b, _cross(first, second)), _dot(first, second))
    return vectors, turns > 0.0


def _edges(vectors: tuple[_Vector, ...]) -> Iterator[tuple[_Vector, _Vector]]:
    """Each edge of a ring, the last vertex joined to the first."""
    for i, start in enumerate(vectors):
        yield start, vectors[(i + 1) % len(vectors)]


def _on_arc(p: _Vector, a: _Vector, b: _Vector) -> bool:
    """The point lies on the arc from a to b, its ends included."""
    normal = _unit(_cross(a, b))
    if normal is None:
        return _angle(p, a) < _NEAR
    if abs(_dot(p, normal)) > _NEAR:
        return False
    return _dot(_cross(a, p), normal) >= -_NEAR and _dot(_cross(p, b), normal) >= -_NEAR


def _on_boundary(p: _Vector, vectors: tuple[_Vector, ...]) -> bool:
    """The point lies on an edge or a vertex of the ring."""
    return any(_on_arc(p, a, b) for a, b in _edges(vectors))


def _turns_around(p: _Vector, vectors: tuple[_Vector, ...]) -> int:
    """How many times the ring turns around the point, counter-clockwise seen from outside the sphere."""
    total = 0.0
    for a, b in _edges(vectors):
        total += math.atan2(_dot(p, _cross(a, b)), _dot(a, b) - _dot(a, p) * _dot(b, p))
    return round(total / (2.0 * math.pi))


def _strictly_inside(p: _Vector, polygon: Polygon) -> bool:
    """The point is inside the polygon and not on its edge."""
    vectors, left = _ring(polygon)
    if _on_boundary(p, vectors):
        return False
    return _turns_around(p, vectors) == (1 if left else -1)


def _inside_or_on(p: _Vector, polygon: Polygon) -> bool:
    """The point is inside the polygon or on its edge."""
    vectors, left = _ring(polygon)
    return _on_boundary(p, vectors) or _turns_around(p, vectors) == (1 if left else -1)


def inside(point: Point, polygon: Polygon) -> bool:
    """SB-0662: the point lies inside the polygon, on the side of smaller area, or on its edge."""
    return _inside_or_on(_vector(point), polygon)


def _between(s: _Vector, a: _Vector, b: _Vector, normal: _Vector) -> int:
    """Where a point of the arc's great circle lies: off the arc, at an end of it, or strictly within it."""
    before, after = _dot(_cross(a, s), normal), _dot(_cross(s, b), normal)
    if before < -_NEAR or after < -_NEAR:
        return _NONE
    return _PROPER if before > _NEAR and after > _NEAR else _TOUCH


def _meeting(a: _Vector, b: _Vector, c: _Vector, d: _Vector) -> int:
    """How the arc from a to b meets the arc from c to d: not at all, by a touch, or by a proper crossing."""
    first, second = _unit(_cross(a, b)), _unit(_cross(c, d))
    if first is None or second is None:
        return _NONE
    line = _unit(_cross(first, second))
    if line is None or _length(_cross(first, second)) < _NEAR:  # one great circle: the arcs overlap or do not
        shared = _on_arc(a, c, d) or _on_arc(b, c, d) or _on_arc(c, a, b) or _on_arc(d, a, b)
        return _TOUCH if shared else _NONE
    best = _NONE
    for s in (line, (-line[0], -line[1], -line[2])):
        on_first, on_second = _between(s, a, b, first), _between(s, c, d, second)
        if on_first and on_second:
            best = max(best, min(on_first, on_second))
    return best


def _folds_back(a: _Vector, b: _Vector, c: _Vector) -> bool:
    """Two successive edges, a to b then b to c, run back over one another."""
    first, second = _unit(_cross(a, b)), _unit(_cross(b, c))
    if first is None or second is None or _length(_cross(first, second)) >= _NEAR:
        return False
    return _dot(first, second) < 0.0


def edges_cross(polygon: Polygon) -> bool:
    """SB-0662, SB-0649: two edges of the polygon share a point other than the vertex successive edges share."""
    vectors, _left = _ring(polygon)
    edges = list(_edges(vectors))
    count = len(edges)
    for i in range(count):
        for j in range(i + 1, count):
            successive = j == i + 1 or (i == 0 and j == count - 1)
            if successive:
                first, second = (edges[i], edges[j]) if j == i + 1 else (edges[j], edges[i])
                if count > 2 and _folds_back(first[0], first[1], second[1]):
                    return True
            elif _meeting(*edges[i], *edges[j]) != _NONE:
                return True
    return False


def repeated_vertex(polygon: Polygon) -> bool:
    """SB-0662, SB-0638: two vertices of the polygon are one point, the last and the first included."""
    seen = set()
    for vector in _ring(polygon)[0]:
        key = (round(vector[0], 12), round(vector[1], 12), round(vector[2], 12))
        if key in seen:
            return True
        seen.add(key)
    return False


def _middle(a: _Vector, b: _Vector) -> _Vector | None:
    """The middle of the arc from a to b."""
    return _unit((a[0] + b[0], a[1] + b[1], a[2] + b[2]))


def _interior_point(polygon: Polygon) -> _Vector | None:
    """A point strictly inside the polygon: the middle of three successive vertices that form an ear."""
    vectors, _left = _ring(polygon)
    for i, b in enumerate(vectors):
        a, c = vectors[i - 1], vectors[(i + 1) % len(vectors)]
        candidate = _unit((a[0] + b[0] + c[0], a[1] + b[1] + c[1], a[2] + b[2] + c[2]))
        if candidate is not None and _strictly_inside(candidate, polygon):
            return candidate
    return None


def _point_of(vector: _Vector) -> Point:
    """The latitude and longitude, in degrees, of a unit vector."""
    return (math.degrees(math.asin(max(-1.0, min(1.0, vector[2])))), math.degrees(math.atan2(vector[1], vector[0])))


def _along(a: _Vector, b: _Vector, fraction: float) -> _Vector | None:
    """The point a fraction of the way from a to b on the great-circle arc."""
    angle = _angle(a, b)
    if angle < 1e-12:
        return a
    if math.pi - angle < 1e-12:
        return None
    first, second = math.sin((1 - fraction) * angle) / math.sin(angle), math.sin(fraction * angle) / math.sin(angle)
    return _unit(tuple(first * x + second * y for x, y in zip(a, b)))  # type: ignore[arg-type]


def interior_points(polygon: Polygon, count: int) -> tuple[Point, ...]:
    """`count` distinct points inside the polygon (SB-0662), for placing test traffic; raises ValueError when it
    finds fewer.

    Candidates, in this order: the centre (the normalised sum of the vertices' unit vectors), then for each vertex in
    order the point a quarter of the way from the centre to it and the point halfway, on the great-circle arc. Each is
    rounded to 6 decimals and kept when it is inside and not kept already, so what is returned is what was tested."""
    vectors = _ring(polygon)[0]
    centre = _unit((sum(v[0] for v in vectors), sum(v[1] for v in vectors), sum(v[2] for v in vectors)))
    candidates: list[_Vector | None] = [centre]
    if centre is not None:
        for vertex in vectors:
            candidates += [_along(centre, vertex, 0.25), _along(centre, vertex, 0.5)]
    kept: list[Point] = []
    for candidate in candidates:
        if len(kept) >= count:
            break
        if candidate is None:
            continue
        lat, lng = _point_of(candidate)
        point = (round(lat, 6), round(lng, 6))
        if point not in kept and inside(point, polygon):
            kept.append(point)
    if len(kept) < count:
        raise ValueError(f"found {len(kept)} points inside the polygon, not {count}")
    return tuple(kept)


def _cross_properly(first: Polygon, second: Polygon) -> bool:
    """An edge of one polygon crosses an edge of the other, within both."""
    ours, theirs = list(_edges(_ring(first)[0])), list(_edges(_ring(second)[0]))
    return any(_meeting(a, b, c, d) == _PROPER for a, b in ours for c, d in theirs)


def _probes(polygon: Polygon) -> list[_Vector]:
    """The vertices of a polygon and the middles of its edges."""
    vectors, _left = _ring(polygon)
    middles = [_middle(a, b) for a, b in _edges(vectors)]
    return [*vectors, *(m for m in middles if m is not None)]


def _edges_meet(first: Polygon, second: Polygon) -> bool:
    """An edge of one polygon meets an edge of the other: crossing it or only touching it."""
    ours, theirs = list(_edges(_ring(first)[0])), list(_edges(_ring(second)[0]))
    return any(_meeting(a, b, c, d) != _NONE for a, b in ours for c, d in theirs)


def intersects(first: Polygon, second: Polygon) -> bool:
    """SB-0662: the two polygons have a point in common; shapes are closed, so polygons that only touch intersect."""
    if _edges_meet(first, second):
        return True
    for ours, theirs in ((first, second), (second, first)):
        if any(_inside_or_on(p, theirs) for p in _probes(ours)):
            return True
        within_ours = _interior_point(ours)
        if within_ours is not None and _strictly_inside(within_ours, theirs):
            return True
    return False


def within(inner: Polygon, outer: Polygon) -> bool:
    """The first polygon lies inside the second; it may share part of its edge."""
    if not all(_inside_or_on(p, outer) for p in _probes(inner)):
        return False
    if _cross_properly(inner, outer):
        return False
    return not any(_strictly_inside(p, inner) for p in _ring(outer)[0])


def distance_nm(first: Point, second: Point) -> float:
    """The great-circle distance between two points, in nautical miles."""
    return _angle(_vector(first), _vector(second)) * _MEAN_RADIUS_M / _NAUTICAL_MILE_M


def _angle_to_arc(p: _Vector, a: _Vector, b: _Vector) -> float:
    """The angle from a point to the nearest point of the arc from a to b."""
    normal = _unit(_cross(a, b))
    if normal is None:
        return _angle(p, a)
    foot = _unit(_cross(normal, _cross(p, normal)))
    if foot is not None and _between(foot, a, b, normal) != _NONE:
        return abs(math.asin(max(-1.0, min(1.0, _dot(p, normal)))))
    return min(_angle(p, a), _angle(p, b))


def _to_edge(p: _Vector, vectors: tuple[_Vector, ...]) -> float:
    """The angle from a point to the nearest point of a ring's edges."""
    return min(_angle_to_arc(p, a, b) for a, b in _edges(vectors))


def _nm(angle: float) -> float:
    """An angle at the centre of the sphere as a distance on it, in nautical miles."""
    return angle * _MEAN_RADIUS_M / _NAUTICAL_MILE_M


def _radians(distance_nm: float) -> float:
    """A distance on the sphere, in nautical miles, as the angle at its centre."""
    return distance_nm * _NAUTICAL_MILE_M / _MEAN_RADIUS_M


def distance_outside_nm(point: Point, polygon: Polygon) -> float:
    """How far outside the polygon a point lies, in nautical miles (P-30): zero for a point inside it."""
    p = _vector(point)
    if _inside_or_on(p, polygon):
        return 0.0
    return _nm(_to_edge(p, _ring(polygon)[0]))


def near(point: Point, polygon: Polygon, margin_nm: float = 0.0) -> bool:
    """The point lies inside the polygon taken `margin_nm` outward, or inward when the margin is negative; with
    no margin, inside it or on its edge (SB-0662)."""
    if margin_nm == 0.0:
        return inside(point, polygon)
    if margin_nm > 0.0:
        return distance_outside_nm(point, polygon) <= margin_nm
    p = _vector(point)
    return _inside_or_on(p, polygon) and _to_edge(p, _ring(polygon)[0]) >= _radians(-margin_nm) - _NEAR


def gap_nm(first: Polygon, second: Polygon) -> float:
    """How far apart two polygons lie, in nautical miles: zero when they intersect or touch."""
    if intersects(first, second):
        return 0.0
    ours, theirs = _ring(first)[0], _ring(second)[0]
    nearest = min(min(_to_edge(p, theirs) for p in ours), min(_to_edge(p, ours) for p in theirs))
    return _nm(nearest)


def _on_both(normal: _Vector, offset: float, other: _Vector, other_offset: float) -> list[_Vector]:
    """The points of the sphere on two planes, each given by its unit normal and its distance from the centre:
    where a great circle or a small circle meets another."""
    along = _cross(normal, other)
    size = _length(along)
    if size < _NEAR:
        return []  # parallel planes: no point, or a whole circle, which gives no corner
    cosine = _dot(normal, other)
    first = (offset - other_offset * cosine) / (size * size)
    second = (other_offset - offset * cosine) / (size * size)
    foot = tuple(first * normal[i] + second * other[i] for i in range(3))
    left = 1.0 - _dot(foot, foot)  # type: ignore[arg-type]
    if left < 0.0:
        return []
    reach = math.sqrt(left) / size
    return [tuple(foot[i] + sign * reach * along[i] for i in range(3)) for sign in (1.0, -1.0)]  # type: ignore[misc]


def _reaches_inside(first: Polygon, second: Polygon, depth: float) -> bool:
    """Some point of the first polygon lies inside the second, at least `depth` (an angle) from its edge."""
    ours, theirs = _ring(first)[0], _ring(second)[0]

    def deep(p: _Vector) -> bool:
        return _inside_or_on(p, first) and _inside_or_on(p, second) and _to_edge(p, theirs) >= depth - _NEAR

    if any(deep(p) for p in ours):
        return True
    normals = [normal for normal in (_unit(_cross(a, b)) for a, b in _edges(theirs)) if normal is not None]
    lines = [(normal, sign * math.sin(depth)) for normal in normals for sign in (1.0, -1.0)]
    lines += [(vertex, math.cos(depth)) for vertex in theirs]  # the circle drawn `depth` away from each vertex
    cuts = [(normal, 0.0) for normal in (_unit(_cross(a, b)) for a, b in _edges(ours)) if normal is not None]
    pairs = [(cut, line) for cut in cuts for line in lines]
    pairs += [(line, other) for index, line in enumerate(lines) for other in lines[index + 1 :]]
    return any(deep(p) for (n, c), (m, d) in pairs for p in _on_both(n, c, m, d))


def meets(first: Polygon, second: Polygon, margin_nm: float = 0.0) -> bool:
    """The first polygon intersects the second taken `margin_nm` outward, or inward when the margin is negative
    (P-30); with no margin, `intersects`. Taken outward, two polygons that touch meet."""
    if margin_nm == 0.0:
        return intersects(first, second)
    if margin_nm > 0.0:
        return gap_nm(first, second) <= margin_nm
    return _reaches_inside(first, second, _radians(-margin_nm))
