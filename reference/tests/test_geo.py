"""SB-0662: polygons whose edges are great-circle arcs, the inside being the side of smaller area."""

import math

from sbref import geo

SQUARE = ((0.0, 10.0), (0.0, 12.0), (2.0, 12.0), (2.0, 10.0))
BOW_TIE = ((0.0, 10.0), (0.0, 12.0), (2.0, 10.0), (2.0, 12.0))
WEST, EAST, PARALLEL = 0.0, 40.0, 60.0


def arc_latitude(parallel: float, west: float, east: float, longitude: float) -> float:
    """The latitude, at a longitude, of the great circle through two points of one parallel: tan(lat) = k cos(dl)."""
    middle = math.radians((west + east) / 2.0)
    crest = math.atan(math.tan(math.radians(parallel)) / math.cos(math.radians(east - west) / 2.0))
    return math.degrees(math.atan(math.tan(crest) * math.cos(math.radians(longitude) - middle)))


def test_a_point_between_two_meridians_whatever_the_winding() -> None:
    crossing = ((-1.0, 10.0), (-1.0, 12.0), (1.0, 12.0), (1.0, 10.0))
    for polygon in (crossing, tuple(reversed(crossing))):
        assert geo.inside((0.0, 11.0), polygon)
        assert not geo.inside((0.0, 13.0), polygon)
        assert not geo.inside((0.0, -169.0), polygon)  # the far side of the sphere is the larger side


def test_an_edge_bows_towards_the_pole() -> None:
    crest = arc_latitude(PARALLEL, WEST, EAST, 20.0)
    assert 61.4 < crest < 61.6  # independent of geo: the arc rises about a degree and a half above the parallel
    south_of_arc = ((50.0, WEST), (50.0, EAST), (PARALLEL, EAST), (PARALLEL, WEST))  # its northern edge is the arc
    north_of_arc = ((PARALLEL, WEST), (PARALLEL, EAST), (70.0, EAST), (70.0, WEST))  # its southern edge is the arc
    between = (PARALLEL + 0.5, 20.0)  # north of the parallel, south of the arc
    for polygon in (south_of_arc, tuple(reversed(south_of_arc))):
        assert geo.inside(between, polygon)
        assert geo.inside((crest - 0.01, 20.0), polygon)
        assert not geo.inside((crest + 0.01, 20.0), polygon)
    for polygon in (north_of_arc, tuple(reversed(north_of_arc))):
        assert not geo.inside(between, polygon)
        assert geo.inside((crest + 0.01, 20.0), polygon)


def test_the_complement_side_is_outside() -> None:
    cap = ((80.0, 0.0), (80.0, 90.0), (80.0, 180.0), (80.0, -90.0))
    assert geo.inside((90.0, 0.0), cap) and geo.inside((85.0, 45.0), cap)
    assert not geo.inside((0.0, 0.0), cap) and not geo.inside((-90.0, 0.0), cap)


def test_point_on_an_edge_is_inside() -> None:
    """SB-0662: shapes are closed. The square lies on the equator and the prime meridian, where the arithmetic is
    exact: a point on an edge, on a vertex, is inside; one a hair beyond is not."""
    assert geo.inside((1.0, 10.0), SQUARE) and geo.inside((0.0, 10.0), SQUARE)
    corner = ((0.0, 0.0), (0.0, 2.0), (2.0, 2.0), (2.0, 0.0))
    for on_it in ((0.0, 1.0), (1.0, 0.0), (1.0, 2.0), (2.0, 1.0), (0.0, 0.0), (2.0, 2.0)):
        assert geo.inside(on_it, corner) and geo.inside(on_it, tuple(reversed(corner)))
    assert not geo.inside((-0.001, 1.0), corner) and not geo.inside((1.0, -0.001), corner)


def test_shapes_that_touch_intersect() -> None:
    """SB-0662: shapes are closed, so two that only touch intersect: along an edge, at a vertex, or by a vertex
    resting on an edge; a flight on a border two states share is then inside both."""
    corner = ((0.0, 0.0), (0.0, 2.0), (2.0, 2.0), (2.0, 0.0))
    along_an_edge = ((0.0, 2.0), (0.0, 4.0), (2.0, 4.0), (2.0, 2.0))
    at_a_vertex = ((2.0, 2.0), (2.0, 4.0), (4.0, 4.0), (4.0, 2.0))
    on_an_edge = ((1.0, 2.0), (1.0, 4.0), (3.0, 4.0), (3.0, 2.0))
    apart = ((0.0, 2.5), (0.0, 4.0), (2.0, 4.0), (2.0, 2.5))
    for other in (along_an_edge, at_a_vertex, on_an_edge):
        assert geo.intersects(corner, other) and geo.intersects(other, corner)
        assert geo.meets(corner, other) and geo.gap_nm(corner, other) == 0.0
    assert not geo.intersects(corner, apart) and not geo.meets(corner, apart)
    border = (1.0, 2.0)  # on the border the first two share
    assert geo.inside(border, corner) and geo.inside(border, along_an_edge)


def test_crossing_edges() -> None:
    assert geo.edges_cross(BOW_TIE)
    assert not geo.edges_cross(SQUARE)
    assert not geo.edges_cross(tuple(reversed(SQUARE)))


def test_repeated_vertex() -> None:
    assert not geo.repeated_vertex(SQUARE)
    assert geo.repeated_vertex((*SQUARE, SQUARE[0]))
    assert geo.repeated_vertex(((0.0, 180.0), (1.0, 170.0), (0.0, -180.0), (-1.0, 170.0)))


def test_two_polygons() -> None:
    disjoint = ((5.0, 10.0), (5.0, 12.0), (7.0, 12.0), (7.0, 10.0))
    overlapping = ((1.0, 11.0), (1.0, 13.0), (3.0, 13.0), (3.0, 11.0))
    contained = ((0.5, 10.5), (0.5, 11.5), (1.5, 11.5), (1.5, 10.5))
    neighbour = ((0.0, 12.0), (0.0, 14.0), (2.0, 14.0), (2.0, 12.0))
    assert not geo.intersects(SQUARE, disjoint) and not geo.within(disjoint, SQUARE)
    assert geo.intersects(SQUARE, overlapping) and not geo.within(overlapping, SQUARE)
    assert geo.intersects(SQUARE, contained) and geo.within(contained, SQUARE) and not geo.within(SQUARE, contained)
    assert geo.within(SQUARE, SQUARE) and geo.intersects(SQUARE, tuple(reversed(SQUARE)))
    assert geo.intersects(SQUARE, neighbour)  # shapes are closed (SB-0662): a shared edge is a point in common


def test_distances() -> None:
    assert abs(geo.distance_nm((0.0, 0.0), (0.0, 1.0)) - 60.04) < 0.01
    assert geo.distance_outside_nm((1.0, 11.0), SQUARE) == 0.0
    assert abs(geo.distance_outside_nm((3.0, 11.0), SQUARE) - 60.0) < 0.1


def test_a_margin_outward() -> None:
    """P-30: a point or a polygon within a margin of a shape meets the shape taken that far outward."""
    below = (-0.003, 11.0)  # 0.18 NM south of the square's southern edge
    assert not geo.near(below, SQUARE) and geo.near(below, SQUARE, 0.25) and not geo.near(below, SQUARE, 0.1)
    strip = ((-0.004, 10.5), (-0.004, 11.5), (-0.5, 11.5), (-0.5, 10.5))  # 0.24 NM south of it
    assert abs(geo.gap_nm(strip, SQUARE) - 0.24) < 0.01 and geo.gap_nm(SQUARE, strip) == geo.gap_nm(strip, SQUARE)
    assert not geo.meets(strip, SQUARE) and geo.meets(strip, SQUARE, 0.25) and not geo.meets(strip, SQUARE, 0.2)
    neighbour = ((0.0, 12.0), (0.0, 14.0), (2.0, 14.0), (2.0, 12.0))
    assert geo.gap_nm(SQUARE, neighbour) == 0.0 and geo.meets(SQUARE, neighbour, 0.25)  # a touch is within any margin
    contained = ((0.5, 10.5), (0.5, 11.5), (1.5, 11.5), (1.5, 10.5))
    assert geo.gap_nm(contained, SQUARE) == 0.0


def test_a_margin_inward() -> None:
    """P-30: a polygon meets a shape taken inward when it reaches further into it than the margin."""
    sliver = ((0.0017, 10.6), (0.0017, 11.0), (0.0033, 10.8))  # 0.1 to 0.2 NM inside the southern edge
    assert geo.meets(sliver, SQUARE) and geo.meets(sliver, SQUARE, -0.15) and not geo.meets(sliver, SQUARE, -0.25)
    over_the_edge = ((1.0, 11.9), (1.0, 13.0), (1.5, 13.0), (1.5, 11.9))  # reaches 6 NM into the square
    assert geo.meets(over_the_edge, SQUARE, -5.0) and not geo.meets(over_the_edge, SQUARE, -7.0)
    around = ((-5.0, 5.0), (-5.0, 17.0), (7.0, 17.0), (7.0, 5.0))  # holds the whole square, which is 120 NM wide
    assert geo.meets(around, SQUARE, -59.0) and not geo.meets(around, SQUARE, -61.0)
    corner = ((1.9, 11.9), (1.9, 13.0), (3.0, 13.0), (3.0, 11.9))  # holds the square's corner, 6 NM a side
    assert geo.meets(corner, SQUARE, -5.0) and not geo.meets(corner, SQUARE, -6.5)
    assert geo.near((1.0, 11.0), SQUARE, -59.0) and not geo.near((1.0, 11.0), SQUARE, -61.0)
    assert not geo.meets(((5.0, 10.0), (5.0, 12.0), (7.0, 12.0), (7.0, 10.0)), SQUARE, -0.25)


C_SHAPE = ((0.0, 0.0), (0.0, 6.0), (2.0, 6.0), (2.0, 2.0), (4.0, 2.0), (4.0, 6.0), (6.0, 6.0), (6.0, 0.0))


def test_interior_points_lie_inside_and_differ() -> None:
    assert not geo.inside((3.0, 3.5), C_SHAPE)  # the C's centre is in its notch, outside it
    for polygon in (SQUARE, C_SHAPE):
        found = geo.interior_points(polygon, 2)
        assert len(found) == 2 and found[0] != found[1]
        assert all(geo.inside(point, polygon) for point in found), found
        assert all(point == (round(point[0], 6), round(point[1], 6)) for point in found)


def test_interior_points_raises_when_it_finds_too_few() -> None:
    import pytest

    with pytest.raises(ValueError):
        geo.interior_points(SQUARE, 50)  # a square has nine candidates at most
