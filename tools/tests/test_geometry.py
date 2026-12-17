"""Shapes on the sphere."""
from __future__ import annotations

import math

import pytest

from sbtools import geometry

XAAA = [(0, 0), (0, 2), (2, 2), (2, 0)]  # lat 0 to 2, lng 0 to 2, great-circle edges


def haversine_nm(a, b) -> float:
    (la1, lo1), (la2, lo2) = (tuple(map(math.radians, p)) for p in (a, b))
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 2 * geometry.R_M * math.asin(math.sqrt(h)) / geometry.M_PER_NM


def test_geometry_great_circle_edge():
    # The north edge, a great circle from (2, 0) to (2, 2), bulges to about 2.0003 at longitude 1.
    assert geometry.contains(XAAA, (2.0002, 1.0))
    assert not geometry.contains(XAAA, (2.001, 1.0))
    assert not geometry.contains(XAAA, (2.0002, 0.05))  # near the corner the arc is still near 2.0
    assert geometry.contains(XAAA, (1.0, 1.0)) and not geometry.contains(XAAA, (-0.1, 1.0))


def test_geometry_smaller_area():
    points = [(1.0, 1.0), (2.0002, 1.0), (3.0, 3.0), (-1.0, 1.0), (0.5, 1.9)]
    for p in points:
        assert geometry.contains(XAAA, p) == geometry.contains(XAAA[::-1], p)
    assert geometry.contains(XAAA[::-1], (1.0, 1.0)) and not geometry.contains(XAAA[::-1], (3.0, 3.0))


def test_geometry_distance():
    d = geometry.distance_nm((0.5, 1.0), XAAA)
    assert abs(d - haversine_nm((0.5, 1.0), (0.0, 1.0))) < 1e-6
    # The foot falls beyond the arc: the distance is to the nearer end.
    assert abs(geometry.distance_nm((-1.0, -1.0), XAAA) - haversine_nm((-1.0, -1.0), (0.0, 0.0))) < 1e-6
    assert abs(geometry.distance_nm((-0.5, 1.0), XAAA) - haversine_nm((-0.5, 1.0), (0.0, 1.0))) < 1e-6
    assert geometry.within_nm(XAAA, (-0.5, 1.0), 31) and not geometry.within_nm(XAAA, (-0.5, 1.0), 29)
    assert geometry.within_nm(XAAA, (1.0, 1.0), 0.0)  # inside counts


def test_geometry_validity():
    assert geometry.valid_polygon(XAAA) is None
    assert geometry.valid_polygon([(0, 0), (1, 1)]) == "too-few"
    assert geometry.valid_polygon([(0, 0), (0, 1), (0, 1), (1, 1)]) == "repeated-vertex"
    assert geometry.valid_polygon([(0, 0), (0, 1), (1, 1), (0, 0)]) == "closed"
    assert geometry.valid_polygon([(0, 0), (1, 1), (1, 0), (0, 1)]) == "crossing-edges"  # a bow-tie


def test_geometry_meets_by_edges():
    horizontal = [(1.5, -1.0), (1.5, 1.0), (1.6, 1.0), (1.6, -1.0)]
    vertical = [(0.0, 0.0), (0.0, 0.1), (3.0, 0.1), (3.0, 0.0)]
    assert geometry.polygons_meet(horizontal, vertical) and geometry.polygons_meet(vertical, horizontal)
    assert not geometry.polygon_inside(horizontal, vertical)
    far = [(10.0, 10.0), (10.0, 11.0), (11.0, 11.0), (11.0, 10.0)]
    assert not geometry.polygons_meet(far, vertical)
    inner = [(0.5, 0.5), (0.5, 1.5), (1.5, 1.5), (1.5, 0.5)]
    assert geometry.polygon_inside(inner, XAAA) and geometry.polygons_meet(inner, XAAA)
    assert not geometry.polygon_inside(XAAA, inner) and geometry.polygons_meet(XAAA, inner)


def test_geometry_refuses_shapes_beyond_a_hemisphere():
    far = [(0.0, 0.0), (0.0, 120.0), (60.0, 60.0), (0.0, -120.0), (-60.0, 60.0)]
    with pytest.raises(geometry.GeometryError):
        geometry.valid_polygon(far)
