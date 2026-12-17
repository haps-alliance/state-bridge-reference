"""The lab kit on a boundary-map file and a state of one's own, and the two helpers it rests on."""

import base64
import hashlib
import io
import json
import time
from pathlib import Path

import pytest
from authority_support import command as authority_command
from conftest import VECTORS
from run_support import NOW, FakeClock
from test_lab_kit import nodes_of

from sbref import geo, payloads
from sbref.lab import __main__ as lab_command
from sbref.lab import kit

DAY = 86400
SQUARES = {"XBAA": (30, 34, -110, -105), "XBAB": (30, 34, -105, -100), "XAZZ": (10, 12, 10, 12)}


def outline(code: str) -> tuple[tuple[float, float], ...]:
    south, north, west, east = SQUARES[code]
    return ((south, west), (south, east), (north, east), (north, west))


def entry(code: str, state: str, box: tuple[float, float, float, float]) -> dict:
    south, north, west, east = box
    corners = [(south, west), (south, east), (north, east), (north, west)]
    return {"region": code, "state": state, "shape": [{"vertices": [{"lat": a, "lng": b} for a, b in corners]}]}


def map_file(tmp_path: Path, regions: list[dict] | None = None, name: str = "own-map.json") -> Path:
    """A boundary-map file in an unusual layout (indent 3, a trailing blank line): a rewrite through JSON would differ."""
    held = regions or [entry("XBAA", "xb", SQUARES["XBAA"]), entry("XBAB", "xb", SQUARES["XBAB"]), entry("XAZZ", "xa", SQUARES["XAZZ"])]
    path = tmp_path / name
    path.write_bytes((json.dumps({"version": "t-map-1", "regions": held}, indent=3) + "\n\n").encode("utf-8"))
    return path


def own_lab(tmp_path: Path, **options) -> Path:  # noqa: ANN003
    options.setdefault("state", "xb")
    return kit.init(tmp_path / "lab", NOW, map_file=map_file(tmp_path), **options)


def lab_facts(directory: Path) -> dict:
    return json.loads((directory / "lab.json").read_text(encoding="utf-8"))


def fleet_points(directory: Path) -> list[tuple[float, float]]:
    held = json.loads((directory / "ois" / "fleet.json").read_text(encoding="utf-8"))
    return [(f["position"]["position"]["lat"], f["position"]["position"]["lng"]) for f in held["flights"]]


def stamp(seconds: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


def template() -> dict:
    return json.loads((VECTORS / "fixtures" / "fleets" / "base.json").read_text(encoding="utf-8"))


OPERATOR = "urn:sb:test:an-operator"


def test_fleet_at_without_places_is_unchanged() -> None:
    held, now = template(), NOW + 5
    text = json.dumps({"flights": [held["flights"][0], held["flights"][3]], "cooperative_zones": [held["cooperative_zones"][0]]})
    for old in ("urn:sb:test:operator-a", "urn:sb:test:operator-b"):
        text = text.replace(old, OPERATOR)
    expected = json.loads(text)
    for flight in expected["flights"]:
        flight["position"]["timestamp"] = stamp(now - 20)
        flight["position"]["simulated"] = True
    expected["cooperative_zones"][0]["zone"]["simulated"] = True
    expected["cooperative_zones"][0]["zone"]["issued_at"] = stamp(now - 3600)
    expected["cooperative_zones"][0]["zone"]["next_recompute_at"] = stamp(now + 3 * 3600)
    expected["cooperative_zones"][0]["zone"]["volume"]["time_start"] = stamp(now - 3600)
    expected["cooperative_zones"][0]["zone"]["volume"]["time_end"] = stamp(now + 6 * 3600)
    expected["operators"] = [{"id": OPERATOR, "complete": True}]
    assert payloads.fleet_at(held, OPERATOR, now) == expected
    assert payloads.fleet_at(held, OPERATOR, now, None) == expected


def test_fleet_at_puts_the_traffic_at_its_places() -> None:
    places = [(40.0, -100.0), (41.5, -99.25)]
    made = payloads.fleet_at(template(), OPERATOR, NOW, places)
    positions = [(f["position"]["position"]["lat"], f["position"]["position"]["lng"]) for f in made["flights"]]
    assert positions == places
    vertices = made["cooperative_zones"][0]["zone"]["volume"]["outline_polygon"]["vertices"]
    assert [(v["lat"], v["lng"]) for v in vertices] == [(39.9, -100.1), (39.9, -99.9), (40.1, -99.9), (40.1, -100.1)]
    for flight in made["flights"]:
        payloads.position(flight["position"])
    payloads.cooperative_zone(made["cooperative_zones"][0]["zone"])
    polar = payloads.fleet_at(template(), OPERATOR, NOW, [(89.95, 10.0), (89.0, 10.0)])
    assert max(v["lat"] for v in polar["cooperative_zones"][0]["zone"]["volume"]["outline_polygon"]["vertices"]) == 90.0


def test_lab_init_copies_the_map_byte_for_byte(tmp_path) -> None:
    source = map_file(tmp_path)
    directory = kit.init(tmp_path / "lab", NOW, map_file=source, state="xb")
    copied = (directory / "maps" / "t-map-1.json").read_bytes()
    assert copied == source.read_bytes() and copied.endswith(b"\n\n") and b'\n   "version"' in copied
    facts = lab_facts(directory)
    assert facts["state"] == "xb" and facts["map_version"] == "t-map-1" and facts["regions"] == ["XBAA", "XBAB"]
    assert facts["map_sha256"] == base64.urlsafe_b64encode(hashlib.sha256(copied).digest()).rstrip(b"=").decode()
    assert facts["flights_in"] == "XBAA" and len(facts["places"]) == 2


def test_lab_authority_files_count_on_a_map_of_its_own(tmp_path) -> None:
    directory = own_lab(tmp_path)
    args = ["--anchor", str(directory / "pki" / "root.cert.pem"), "--crl", str(directory / "pki" / "root.crl.pem"), "--crl", str(directory / "pki" / "ca.crl.pem")]
    code, out, err = authority_command(directory / "authority" / "authority.json", "verify", *args, now=NOW)
    assert code == 0 and "does not count" not in out, out + err
    assert out.count("counts") >= 4
    statement = json.loads(base64.urlsafe_b64decode((directory / "authority" / "out" / "statement.jws").read_text().split(".")[1] + "=="))
    assert [r["region"] for r in statement["regions"]] == ["XBAA", "XBAB"]
    assert json.loads((directory / "authority" / "authority.json").read_text())["state"] == "xb"
    assert statement["boundary_maps"][0]["sha256"] == lab_facts(directory)["map_sha256"]


def test_lab_in_process_end_to_end_on_a_map_of_its_own(tmp_path) -> None:
    directory = own_lab(tmp_path)
    clock = FakeClock()
    _net, ois, client = nodes_of(directory, clock)
    ois.tick(clock.now())
    assert kit.OIS in client.state.check_ins
    client.tick(clock.now())
    shown = client.picture.snapshot(clock.now())
    assert len(shown["flights"]) == 2 and len(shown["cooperative_zones"]) == 1
    for flight in shown["flights"]:
        point = (flight["position"]["position"]["lat"], flight["position"]["position"]["lng"])
        assert geo.inside(point, outline("XBAA")), point


def test_lab_flights_in_another_region(tmp_path) -> None:
    directory = own_lab(tmp_path, flights_in="XBAB")
    points = fleet_points(directory)
    assert len(points) == 2 and all(geo.inside(point, outline("XBAB")) for point in points), points
    assert lab_facts(directory)["flights_in"] == "XBAB"
    with pytest.raises(kit.LabError, match="XAZZ"):
        kit.init(tmp_path / "other", NOW, map_file=map_file(tmp_path), state="xb", flights_in="XAZZ")


def test_lab_refuses_a_state_the_map_does_not_have(tmp_path) -> None:
    source = map_file(tmp_path)
    with pytest.raises(kit.LabError):
        kit.init(tmp_path / "lab", NOW, map_file=source, state="xc")
    with pytest.raises(kit.LabError):
        kit.init(tmp_path / "lab", NOW, map_file=source)  # no state
    out, err = io.StringIO(), io.StringIO()
    assert lab_command.run(["init", str(tmp_path / "cli"), "--map", str(source), "--state", "xc"], lambda: NOW, out, err) == 2
    assert "refused" in err.getvalue() and not (tmp_path / "cli").exists() and not (tmp_path / "lab").exists()
    assert lab_command.run(["init", str(tmp_path / "cli"), "--map", str(source), "--state", "xb", "--regions", "XBAB", "--flights-in", "XBAB"], lambda: NOW, out, err) == 0
    assert lab_facts(tmp_path / "cli")["regions"] == ["XBAB"] and "a trial is in" in out.getvalue()


def test_lab_refuses_a_region_of_another_state(tmp_path) -> None:
    source = map_file(tmp_path)
    with pytest.raises(kit.LabError, match="XAZZ"):
        kit.init(tmp_path / "a", NOW, map_file=source, state="xb", regions=["XAZZ"])
    with pytest.raises(kit.LabError, match="XBZZ"):
        kit.init(tmp_path / "b", NOW, map_file=source, state="xb", regions=["XBAA", "XBZZ"])
    assert not (tmp_path / "a").exists() and not (tmp_path / "b").exists()


def test_lab_refuses_a_file_that_is_not_a_boundary_map(tmp_path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"version": "t-map-1"}))
    with pytest.raises(kit.LabError):
        kit.init(tmp_path / "lab", NOW, map_file=bad, state="xb")
    bad.write_text("not json at all")
    with pytest.raises(kit.LabError):
        kit.init(tmp_path / "lab", NOW, map_file=bad, state="xb")
    with pytest.raises(kit.LabError):
        kit.init(tmp_path / "lab", NOW, map_file=tmp_path / "missing.json", state="xb")


def test_lab_options_need_a_map(tmp_path) -> None:
    for options in ({"state": "xb"}, {"regions": ["XBAA"]}, {"flights_in": "XBAA"}):
        with pytest.raises(kit.LabError):
            kit.init(tmp_path / "lab", NOW, **options)
    assert not (tmp_path / "lab").exists()


def test_lab_refuses_more_regions_than_a_request_may_name(tmp_path) -> None:
    def many(count: int) -> Path:
        letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        regions = [entry(f"XB{letters[i // 26]}{letters[i % 26]}", "xb", (30, 31, i, i + 1)) for i in range(count)]
        return map_file(tmp_path, regions, f"many-{count}.json")

    with pytest.raises(kit.LabError, match="--regions"):
        kit.init(tmp_path / "fifty-one", NOW, map_file=many(51), state="xb")
    assert not (tmp_path / "fifty-one").exists()
    directory = kit.init(tmp_path / "fifty", NOW, map_file=many(50), state="xb")
    assert len(lab_facts(directory)["regions"]) == 50
    named = kit.init(tmp_path / "named", NOW, map_file=many(51), state="xb", regions=["XBAA", "XBAB"])
    assert lab_facts(named)["regions"] == ["XBAA", "XBAB"]


def newest_credential_regions(directory: Path) -> list[str]:
    held = (json.loads(base64.urlsafe_b64decode(f.read_text().split(".")[1] + "==")) for f in (directory / "client" / "authorizations").iterdir())
    return max(held, key=lambda c: c["exp"])["airspace"]["regions"]


def test_lab_refresh_keeps_the_map_the_state_and_the_places(tmp_path) -> None:
    directory = own_lab(tmp_path)
    before = fleet_points(directory)
    done = kit.refresh(directory, NOW + 6 * DAY)
    assert any("reissued" in line for line in done)
    assert newest_credential_regions(directory) == ["XBAA", "XBAB"]
    assert fleet_points(directory) == before == [tuple(p) for p in lab_facts(directory)["places"]]
    assert "/maps/t-map-1.json" in kit.served_files(directory) and "/maps/lab-1.json" not in kit.served_files(directory)


def test_lab_folder_made_before_this_change_still_refreshes(tmp_path) -> None:
    directory = kit.init(tmp_path / "lab", NOW)
    facts = lab_facts(directory)
    for key in ("regions", "flights_in", "places"):
        assert key in facts  # a lab made now records them; the old folder had none
        del facts[key]
    (directory / "lab.json").write_text(json.dumps(facts))
    kit.refresh(directory, NOW + 6 * DAY)
    held = template()
    expected = [(f["position"]["position"]["lat"], f["position"]["position"]["lng"]) for f in (held["flights"][0], held["flights"][3])]
    assert fleet_points(directory) == expected
    assert newest_credential_regions(directory) == ["XAAA", "XAAB"]
    assert "/maps/lab-1.json" in kit.served_files(directory)
