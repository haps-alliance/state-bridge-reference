"""The behaviour the drift check of 5 November led to: decision 0030, SB-0247, SB-0661 and the
warning for a delegation that names more than its credential (design 3.43)."""
from __future__ import annotations

import json
from pathlib import Path

from protocol_helpers import VREL, WORLD, check_leaf, copy_tree
from sbtools import pki as pkimod
from sbtools.generate import generate, write
from sbtools.ids import det_uuid
from sbtools.verifier import compute

BUILT = pkimod.build(WORLD["pki"])
BOWTIE = {"vertices": [{"lat": 0.5, "lng": 0.5}, {"lat": 1.5, "lng": 1.5}, {"lat": 0.5, "lng": 1.5}, {"lat": 1.5, "lng": 0.5}]}
REPEATED = {"vertices": [{"lat": 0.5, "lng": 0.5}, {"lat": 0.5, "lng": 1.5}, {"lat": 0.5, "lng": 0.5}, {"lat": 1.5, "lng": 1.0}]}


def _with_case(tmp: Path, case: dict, world_edit=None) -> dict:
    """Regenerate a copy of the test kit with one more case, and return that case's vector."""
    root = copy_tree(tmp / "repo")
    cases_path = root / f"{VREL}/suites/aq/cases.json"
    cases = json.loads(cases_path.read_text(encoding="utf-8"))
    cases["cases"].append(case)
    cases_path.write_text(json.dumps(cases, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if world_edit:
        world_path = root / f"{VREL}/fixtures/world.json"
        world = json.loads(world_path.read_text(encoding="utf-8"))
        world_edit(world)
        world_path.write_text(json.dumps(world, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write(generate(root), root)
    vector = json.loads((root / f"{VREL}/suites/aq/{case['id']}.json").read_text(encoding="utf-8"))
    return compute(vector, root)


def _case(n: int, **request) -> dict:
    return {"id": f"TV-AQ-{n}", "title": "test only", "role": "ois", "kind": "area-query", "covers": [], "context": "base",
            "request": {"base": "q-xaaa", **request}, "expected": {}}


def test_crossing_edges_refused_after_gate_6(tmp_path):
    """Decision 0030: the crossing-edge test waits until the sender is known, and its refusal is signed."""
    out = _with_case(tmp_path / "a", _case(901, set={"query.areas": [{"polygon": BOWTIE}]}))
    assert (out["code"], out["status"], out["signed"], out["gate"]) == ("malformed", 400, True, 6)
    out = _with_case(tmp_path / "b", _case(902, set={"query.areas": [{"polygon": REPEATED}]}))
    assert (out["code"], out["signed"], out["gate"]) == ("malformed", False, 2)


def test_wildcard_with_nothing_left_is_refused(tmp_path):
    """SB-0661: the wildcard all, with nothing left of what the chain allows after the cut, is refused."""
    def cap_everything(world):
        for name in ("state-a-statement-7", "state-b-statement-3"):
            for region in world["lists"][name]["claims"]["regions"]:
                region["cap"] = ["identification"]
    out = _with_case(tmp_path, _case(903, set={"query.areas": "all"}, delete=["query.boundary_map"]), cap_everything)
    assert (out["code"], out["status"], out["signed"]) == ("area-outside-scope", 403, True)


def test_delegation_naming_more_warns(tmp_path):
    """Design 3.43: a delegation naming a region its credential does not is answered for the overlap, with a warning."""
    def add_d4(world):
        d4 = json.loads(json.dumps(world["authorizations"]["D1"]))
        d4["claims"].update({"jti": "$uuid:D4", "series": "$uuid:D4-series"})
        d4["claims"]["airspace"]["regions"] = ["XAAA", "XBBA"]
        world["authorizations"]["D4"] = d4
    out = _with_case(tmp_path, _case(904, set={"authorizations": ["$jws:C1", "$jws:D4"]}), add_d4)
    assert out["outcome"] == "accepted"
    assert {"code": "region-dropped", "reason": "outside-authorization", "region": "XBBA", "jti": det_uuid("D4")} in out["warnings"]


def test_named_ca_anywhere_on_the_path():
    """SB-0247, design 2.43: the path runs through a named CA, not only the leaf's issuer."""
    root = pkimod.parse_name(WORLD["pki"]["root"]["subject"]).rfc4514_string()
    state_b = pkimod.parse_name(WORLD["pki"]["cas"][1]["subject"]).rfc4514_string()
    assert check_leaf(BUILT, "client-v", WORLD["time"], named_cas=[root]).ok
    result = check_leaf(BUILT, "client-v", WORLD["time"], named_cas=[state_b])
    assert not result.ok and result.reason == "ca-not-named"
