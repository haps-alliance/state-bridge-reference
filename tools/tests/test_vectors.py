"""Regeneration, the vectors, and the verifier's behaviour on the cases that pin it."""
from __future__ import annotations

import copy
import json
import subprocess
import sys

import pytest

from conftest import REPO, TOOLS, check, edit, reasons
from protocol_helpers import VREL, WORLD, copy_tree
from sbtools import jws, payloads
from sbtools.generate import generate, write
from sbtools.ids import det_uuid
from sbtools.schemas import Schemas
from sbtools.verifier import areas, compare, compute, held as _held
from sbtools.world import Context, PlaceholderError, resolve

SUITE = REPO / VREL / "suites" / "aq"


def vector(n: int) -> dict:
    return json.loads((SUITE / f"TV-AQ-{n:03d}.json").read_text(encoding="utf-8"))


def outcome(n: int) -> dict:
    return compute(vector(n), REPO)


def test_payload_roundtrip():
    schemas = Schemas(REPO)
    for f in WORLD["fleets"]["base"]["flights"]:
        pos = payloads.position(f)
        assert not schemas.errors("payloads/position.json", pos)
        view = payloads.read_position(pos)
        assert (view.lat, view.lng, view.geometric_m, view.barometric_m) == (f["lat"], f["lng"], f["alt"], f["pressure_altitude"])
        assert (view.operator_id, view.freshness_s, view.measured, view.extrapolated) == (
            f["operator"], f["freshness_s"], f["measured"], f["extrapolated"])
        assert view.flight_id == det_uuid("flight:" + f["name"])
    for a in WORLD["fleets"]["base"]["cooperative_zones"]:
        area = payloads.cooperative_zone(a)
        assert not schemas.errors("payloads/cooperative-zone.json", area)
        view = payloads.read_cooperative_zone(area)
        assert view.outline == [tuple(p) for p in a["polygon"]]
        assert (view.lower_m, view.upper_m, a["reference"]) == (a["altitude_lower"], a["altitude_upper"], "barometric")
        assert view.flight_ids == [det_uuid("flight:" + n) for n in a["flights"]]
    assert payloads.read_polygon(payloads.polygon([(1.0, 2.0), (3.0, 4.0), (5.0, 6.0)])) == [(1.0, 2.0), (3.0, 4.0), (5.0, 6.0)]
    assert payloads.read_vertical({"lower": {"value": 1, "reference": "barometric"}, "upper": {"value": 2, "reference": "barometric"}}) == (1, 2)
    for lower, upper in (("geometric", "barometric"), ("barometric", "geometric"), ("geometric", "geometric")):
        with pytest.raises(payloads.PayloadError):
            payloads.read_vertical({"lower": {"value": 1, "reference": lower}, "upper": {"value": 2, "reference": upper}})


def test_vectors_regenerate_identically(tmp_path):
    out = tmp_path / "out"
    proc = subprocess.run([sys.executable, "-m", "sbtools.generate", "--all", "--out", str(out)],
                          capture_output=True, text=True, cwd=TOOLS, env={"PYTHONPATH": str(TOOLS), "PATH": ""})
    assert proc.returncode == 0, proc.stderr
    written = sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file())
    manifest = json.loads((out / VREL / "manifest.json").read_text(encoding="utf-8"))
    assert f"{VREL}/manifest.json" in written
    assert sorted(f"{VREL}/{v['file']}" for v in manifest["vectors"]) == [p for p in written if "/suites/" in p]
    assert len(written) == len(generate(REPO))
    for rel in written:
        assert (out / rel).read_bytes() == (REPO / rel).read_bytes(), f"{rel} differs from the repository"
    assert not [p for p in written if "world.json" in p or p.endswith("cases.json") or p.endswith("recipes.json")]


def test_vectors_check_clean_on_the_repository():
    rc, out = check("vectors", REPO)
    assert (rc, out) == (0, ""), out
    rc, out = check("vectors", REPO, "--suite", "aq")
    assert (rc, out) == (0, ""), out


def test_vectors_all_agree():
    paths = sorted(SUITE.glob("TV-AQ-*.json"))
    manifest = json.loads((REPO / VREL / "manifest.json").read_text(encoding="utf-8"))
    assert len(paths) == len([v for v in manifest["vectors"] if v["suite"] == "aq"]) > 0
    for path in paths:
        v = json.loads(path.read_text(encoding="utf-8"))
        assert compare(v["expected"], compute(v, REPO)) == [], v["id"]


def test_vectors_detects_wrong_expectation(tmp_path):
    root = copy_tree(tmp_path / "repo")
    edit(root, f"{VREL}/suites/aq/TV-AQ-006.json", '"status": 401', '"status": 400')
    rc, out = check("vectors", root)
    assert rc == 1 and "vector-mismatch" in reasons(out), out
    assert "TV-AQ-006.json" in out and "status" in out
    # compare itself
    assert compare({"outcome": "refused", "status": 400}, {"outcome": "refused", "status": 401})


def test_vectors_stale_and_missing(tmp_path):
    root = copy_tree(tmp_path / "repo")
    (root / f"{VREL}/suites/aq/TV-AQ-005.json").unlink()
    edit(root, f"{VREL}/manifest.json", '"TV-AQ"', '"TV-XX"')
    (root / f"{VREL}/pki/TEST-ONLY-stray.cert.pem").write_text("x")
    rc, out = check("vectors", root)
    assert rc == 1 and {"regen-diff", "stale-manifest"} <= reasons(out), out
    assert "TEST-ONLY-stray" in out and "TV-AQ-005.json" in out


def test_compare_rules():
    assert compare({"flights": ["a", "b"]}, {"flights": ["b", "a"]}) == []
    assert compare({"items": [1, 2]}, {"items": [2, 1]})
    assert compare({"warnings": [{"x": 1}, {"x": 1}]}, {"warnings": [{"x": 1}]})
    assert compare({"warnings": [{"x": 1}, {"y": 2}]}, {"warnings": [{"y": 2}, {"x": 1}]}) == []
    assert compare({"flight_credentials": {"f": ["a", "b"]}}, {"flight_credentials": {"f": ["b", "a"]}})
    assert compare({"relied_on": {"authority_statements": [1], "crls": [1, 2]}}, {"relied_on": {"authority_statements": [1], "crls": [2, 1]}}) == []
    assert compare({"status": 200}, {"status": 200, "extra": 1}) == []  # a key absent from expected is not compared
    assert compare({"a": 1}, {}) != []


def test_world_placeholders():
    ctx = Context(time=1000, request_jti="r", subjects={"x": "CN=x"})
    assert resolve({"a": ["$T", "$T+5", "$T-7", "$uuid:q", "$flight:F1", "$area:CA1", "$subject:x", "$request_jti"]}, ctx)["a"][:3] == [1000, 1005, 993]
    assert resolve({"$repeat_string": {"text": "ab", "count": 3}}, ctx) == "ababab"
    assert resolve({"$repeat_item": {"item": {"k": "$T"}, "count": 2}}, ctx) == [{"k": 1000}, {"k": 1000}]
    assert resolve({"$flight:F1": 1}, ctx) == {det_uuid("flight:F1"): 1}
    for bad in ("$nope", "$T+x", "$jti:C1", "$sha256:request", "$default"):
        with pytest.raises(PlaceholderError):
            resolve(bad, ctx)
    with pytest.raises(PlaceholderError):
        resolve({"$nope": 1, "b": 2}, ctx)


def test_generate_is_deterministic_in_memory():
    first, second = generate(REPO), generate(REPO)
    assert list(first) == list(second) and all(first[k] == second[k] for k in first)
    assert not [k for k in first if k.startswith("/") or ".." in k]  # no absolute or escaping paths
    blob = b"".join(v for k, v in first.items() if not k.endswith(".pem"))
    assert str(REPO).encode() not in blob


def test_verifier_gate_order():
    # A bad signature and a revoked credential: gate 5 refuses first, unsigned.
    out = outcome(21)
    assert (out["gate"], out["code"], out["status"], out["signed"]) == (5, "unauthenticated", 401, False)
    # The same request with a good signature reaches gate 7.
    assert outcome(17)["gate"] == 7


def test_verifier_region_is_its_own_shape():
    """Decision 0056, SB-0610, SB-0658: item XAAA is the region's own shape, 0 to 2 N and 0 to 2 E. F1 (1.0 N) is
    returned; F2 (2.5 N, 30 NM north of the edge), F3 and F4 (2.4 E, in XAAB) are not. Red if BoundaryMap.shapes (areas.py)
    widens a region by 50 NM again, which would return F2 and F4."""
    out = outcome(1)
    assert det_uuid("flight:F2") not in out["flights"] and det_uuid("flight:F3") not in out["flights"]
    assert set(out["flights"]) == {det_uuid("flight:F1")}


def test_verifier_by_name():
    out = outcome(18)
    assert out["items"][1] == {"index": 1, "status": "dropped", "reason": "outside-authorization"}
    assert out["warnings"] == [{"code": "region-dropped", "reason": "outside-authorization", "index": 1, "region": "XAAC"}]


def test_verifier_tolerance():
    assert outcome(23)["anomalies"] == []
    out = outcome(24)
    assert out["anomalies"] == [{"flight": det_uuid("flight:F9"), "reason": "area"}] and out["fault_report"] == "content-invalid"


def test_verifier_client_discards_a_forged_binding():
    v = vector(23)
    other = vector(24)
    v["input"]["request"] = other["input"]["request"]  # a request the answer is not bound to
    assert compute(v, REPO) == {"outcome": "discarded", "fault_report": "request-mismatch"}
    v = vector(23)
    v["input"]["answered_from"] = "https://elsewhere.example.test"
    assert compute(v, REPO) == {"outcome": "discarded", "fault_report": "signer-mismatch"}
    v = vector(23)
    body = v["input"]["response"]["body"]
    v["input"]["response"]["body"] = body[:-4] + ("AAAA" if body[-4:] != "AAAA" else "BBBB")
    assert compute(v, REPO) == {"outcome": "discarded", "fault_report": "signature-invalid"}


def test_verifier_refusal_details():
    assert outcome(5)["versions"] == [{"core": "0.0"}]
    assert outcome(7)["time"] == WORLD["time"]
    assert outcome(15)["retry_after"] is True
    assert outcome(22)["truncated"] is True and outcome(22)["flight_count"] == 2000
    assert outcome(19)["code"] == "scope-not-granted"


def test_verifier_untrusted_state(tmp_path):
    """Decision 0028: an OIS that serves State A only counts a State B credential for nothing, and the
    delegation under it has no valid parent (TV-AQ-025, SB-0650, SB-0653)."""
    out = outcome(25)
    assert (out["code"], out["gate"], out["signed"]) == ("credential-invalid", 7, True)
    assert out["rejected"] == [
        {"index": 0, "jti": det_uuid("CB2"), "reason": "issuer-not-trusted"},
        {"index": 1, "jti": det_uuid("D5"), "reason": "no-valid-parent"},
    ]
    # The same two credentials are accepted by an OIS that serves both states: trust is the context's choice.
    both = vector(25)
    both["context"]["states"] = vector(26)["context"]["states"]
    both["context"]["lists"] = vector(26)["context"]["lists"]
    assert compute(both, REPO)["outcome"] == "accepted"  # the request there asks for XBBA, State B's own region
    # A request for XAAA with only CB2 and D5: State B's chain is cut to XBBA (decision 0044), nothing of the
    # request is left, and SB-0661 gives a signed 403 area-outside-scope. Built in a copy of the kit.
    root = copy_tree(tmp_path / "repo")
    cases_path = root / f"{VREL}/suites/aq/cases.json"
    cases = json.loads(cases_path.read_text(encoding="utf-8"))
    case = next(c for c in cases["cases"] if c["id"] == "TV-AQ-026")
    case["request"] = {"base": "q-xaaa", "set": {"authorizations": ["$jws:CB2", "$jws:D5"]}}
    cases_path.write_text(json.dumps(cases, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write(generate(root), root)
    v26 = json.loads((root / f"{VREL}/suites/aq/TV-AQ-026.json").read_text(encoding="utf-8"))
    assert [i for i in jws.parse(v26["input"]["body"]).claims["query"]["areas"]] == [{"region": "XAAA"}]
    out = compute(v26, root)
    assert (out["outcome"], out["status"], out["code"], out["signed"]) == ("refused", 403, "area-outside-scope", True)


def test_verifier_two_states_one_region():
    """TV-AQ-026, decision 0044: both states claim XAAA, the boundary map assigns it to State A. State B's
    chain keeps XBBA and has XAAA capped, with a warning, and every flight names only C1."""
    out = outcome(26)
    assert [c["authorizations"] for c in out["chains"]] == [[det_uuid("C1"), det_uuid("D1")], [det_uuid("CB2"), det_uuid("D5")]]
    b_chain = out["chains"][1]
    assert (b_chain["regions"], b_chain["capped"]) == (["XBBA"], ["XAAA"])
    assert out["warnings"] == [{"code": "region-dropped", "reason": "capped", "region": "XAAA", "jti": det_uuid("CB2")}]
    assert out["flights"] and all(roots == [det_uuid("C1")] for roots in out["flight_credentials"].values())
    assert out["relied_on"]["authority_statements"] == [
        {"issuer": "urn:sb:test:authority-a", "seq": 7}, {"issuer": "urn:sb:test:authority-b", "seq": 3}]


def test_verifier_client_each_chain_in_its_own_terms():
    """Decisions 0032 and 0033: the client reruns State B's chain against State B's own statement, in the
    version the chain names. TV-AQ-027 keeps the flight only that chain covers. Without State B's statement
    the client cannot rerun that chain, and the flight becomes an anomaly; so it does in TV-AQ-028, whose
    chain names a version State B does not pin."""
    flagged = [{"flight": det_uuid("flight:F10"), "reason": "area"}]
    assert outcome(27)["anomalies"] == []
    v = vector(27)
    v["context"]["states"] = [u for u in v["context"]["states"] if "urn:sb:test:authority-b" not in u["authorities"]]
    assert compute(v, REPO)["anomalies"] == flagged
    assert outcome(28)["anomalies"] == flagged


def test_verifier_client_counts_a_chain_only_when_its_state_lists_it():
    """SB-5611, decision 0042: in TV-AQ-027, with State B listing no client (authority-b-clients-3 in place of
    -5), the client counts State B's chain for nothing, and F10, which only that chain covers, is an anomaly."""
    v = vector(27)
    assert outcome(27)["anomalies"] == []
    lists = v["context"]["lists"]
    old = "fixtures/lists/authority-b-clients-5.jws"
    assert old in lists
    v["context"]["lists"] = [old.replace("clients-5", "clients-3") if x == old else x for x in lists]
    assert compute(v, REPO)["anomalies"] == [{"flight": det_uuid("flight:F10"), "reason": "area"}]


def test_verifier_version_per_statement(tmp_path):
    """Decision 0006 as amended: each chain is evaluated in the version its own statement pins. In a copy
    of the test kit State B pins only bm-0, the request names bm-1 and asks for
    `all`, and a flight inside State B's own region XBBA is added to the fleet. The control, with bm-0
    untouched, tags that flight with CB2 only (State A's chain does not cover XBBA); with bm-0's XBBA
    shapes moved away, State B's chain, read in bm-0, no longer returns it. Evaluating that chain in the
    request's bm-1 would still return it."""
    root = copy_tree(tmp_path / "repo")
    world_path = root / f"{VREL}/fixtures/world.json"
    world = json.loads(world_path.read_text(encoding="utf-8"))
    world["lists"]["state-b-statement-3"]["claims"]["boundary_maps"] = [
        {"version": "bm-0", "url": "https://maps.example.test/boundary-maps/bm-0.json", "sha256": "$sha256:boundary-map:bm-0"}]
    flights = world["fleets"]["base"]["flights"]
    extra = copy.deepcopy(next(f for f in flights if f["name"] == "F1"))
    extra.update(name="F20", lat=1.0, lng=-1.0)  # inside XBBA
    flights.append(extra)
    world_path.write_text(json.dumps(world, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    cases_path = root / f"{VREL}/suites/aq/cases.json"
    cases = json.loads(cases_path.read_text(encoding="utf-8"))
    case = next(c for c in cases["cases"] if c["id"] == "TV-AQ-026")
    case["request"]["set"]["query.areas"] = "all"
    cases_path.write_text(json.dumps(cases, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write(generate(root), root)
    v26 = json.loads((root / f"{VREL}/suites/aq/TV-AQ-026.json").read_text(encoding="utf-8"))
    control = compute(v26, root)
    assert control["outcome"] == "accepted" and control["boundary_map"] == "bm-1"
    # Decision 0033: the answer keeps the request's version, and each chain names its own.
    assert [c["boundary_map"] for c in control["chains"]] == ["bm-1", "bm-0"]
    f20 = det_uuid("flight:F20")
    assert control["flight_credentials"][f20] == [det_uuid("CB2")]
    bm0_path = root / f"{VREL}/fixtures/boundary-maps/bm-0.json"
    bm0 = json.loads(bm0_path.read_text(encoding="utf-8"))
    for region in bm0["regions"]:
        if region["region"] == "XBBA":
            region["shape"] = [payloads.polygon([(40.0, 40.0), (40.0, 41.0), (41.0, 41.0), (41.0, 40.0)])]
    bm0_path.write_text(json.dumps(bm0, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    out = compute(v26, root)
    assert out["outcome"] == "accepted" and out["flights"] and f20 not in out["flights"]
    assert {tuple(r) for r in out["flight_credentials"].values()} == {(det_uuid("C1"),)}


def test_verifier_authority_checked_against_configured_cas(tmp_path):
    """SB-0247, SB-0255, decision 0035: a credential's authority runs through the CAs configured for its
    state, not the CAs its statement claims. Naming State B's CA inside State A's statement changes nothing."""
    root = copy_tree(tmp_path / "repo")
    world_path = root / f"{VREL}/fixtures/world.json"
    world = json.loads(world_path.read_text(encoding="utf-8"))
    world["lists"]["state-a-statement-7"]["claims"]["ca"] = ["$subject:state-b-ca"]
    world_path.write_text(json.dumps(world, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write(generate(root), root)
    v = json.loads((root / f"{VREL}/suites/aq/TV-AQ-001.json").read_text(encoding="utf-8"))
    assert compute(v, root)["outcome"] == "accepted"


@pytest.mark.parametrize("n", [26, 27, 29, 42, 43, 44, 45])
def test_vectors_detect_a_wrong_expectation_on_the_new_rules(n):
    """The comparison reports a changed expectation on each vector the decisions 0041 to 0045 added or changed."""
    v = vector(n)
    assert compare(v["expected"], compute(v, REPO)) == []
    if v["role"] == "client":
        v["expected"]["outcome"] = "discarded"
    else:
        v["expected"]["accepted"] = v["expected"]["accepted"][:-1]
    assert compare(v["expected"], compute(v, REPO))


def test_boundary_map_carries_the_state_of_each_region():
    """Decision 0044: each region of the file says which state the map assigns it to, after its name."""
    files = generate(REPO)
    bm = json.loads(files[f"{VREL}/fixtures/boundary-maps/bm-1.json"])
    assert {r["region"]: r["state"] for r in bm["regions"]} == {"XAAA": "xa", "XAAB": "xa", "XAAC": "xa", "XBBA": "xb"}
    assert all(list(r) == ["region", "state", "shape"] for r in bm["regions"]), "no buffered shape: decision 0056"


def test_usable_regions_cut_a_region_assigned_to_another_state():
    """SB-0325: State B's statement claims XBBA and XAAA; the map assigns XAAA to xa, so State B reads XBBA only."""
    h = _held.load(vector(26), REPO)
    statement = h.statements["urn:sb:test:authority-b"]
    bmap = areas.BoundaryMap(h.boundary_maps["bm-1"])
    assert bmap.state_of("XAAA") == "xa" and bmap.state_of("XBBA") == "xb" and bmap.state_of("XZZZ") is None
    assert areas.usable_regions(statement, bmap, "xb") == ["XBBA"]
    assert areas.usable_regions(statement, bmap, "xa") == ["XAAA"]  # the filter is the code given, not the statement's order
    assert areas.usable_regions(h.statements["urn:sb:test:authority-a"], bmap, "xa") == ["XAAA", "XAAB", "XAAC"]


def test_a_pin_counts_only_at_the_configured_hash():
    """SB-0536: the receiver's hash is that of the file it holds for the version; a statement pinning another hash
    under the same version gets no counting pin (TV-AQ-044), and a pin of a version the receiver has no file for counts for nothing."""
    h = _held.load(vector(26), REPO)
    assert h.counting_pins(h.statements["urn:sb:test:authority-b"]) == ["bm-1"]
    changed = copy.deepcopy(h.statements["urn:sb:test:authority-b"])
    changed["boundary_maps"][0]["sha256"] = h.map_hashes["bm-0"]  # bm-1 pinned at the hash of bm-0
    assert h.counting_pins(changed) == []
    changed["boundary_maps"].append({"version": "bm-0", "url": "https://x.example.test", "sha256": h.map_hashes["bm-0"]})
    assert h.counting_pins(changed) == ["bm-0"]
    changed["boundary_maps"].append({"version": "bm-9", "url": "https://x.example.test", "sha256": h.map_hashes["bm-0"]})
    assert h.counting_pins(changed) == ["bm-0"]
    h44 = _held.load(vector(44), REPO)
    assert h44.counting_pins(h44.statements["urn:sb:test:authority-b"]) == []
    assert h44.pinned_by_any() == {"bm-1", "bm-0"}  # State A's pins still count, State B's pin of bm-0 does not add one


def test_anchors_are_those_of_the_state_the_id_names():
    """SB-0257, decision 0041: `test` is the trial's anchors, another assigner the anchors of the state with that
    code, an unknown code none."""
    h = _held.load(vector(26), REPO)
    xa, xb = h.state_by_code("xa"), h.state_by_code("xb")
    assert h.anchors_for("urn:sb:test:client-v") is h.anchors
    assert h.anchors_for("urn:sb:xb:client-v") is xb.anchors and xb.anchors is not h.anchors
    assert h.anchors_for("urn:sb:xa:entity-e") is xa.anchors
    assert h.anchors_for("urn:sb:zz:client-v") == [] and h.state_by_code("zz") is None
    assert h.anchors_for("not-an-id") == []


def test_an_entity_client_list_counts_only_when_a_trusted_list_names_it():
    """Decision 0043: Entity E's client list is held in TV-AQ-045, where State B's list names it with a
    client_list; with State B's list of TV-AQ-042, which names no client_list, it is not held, and Client V
    has no State B listing."""
    v = vector(45)
    h = _held.load(v, REPO)
    assert any(x["list"] == "entity-clients" for x in h.lists)
    assert [(ls.authority, ls.entity) for ls in h.listings_of("urn:sb:test:client-v")] == [
        ("urn:sb:test:authority-a", None), ("urn:sb:test:authority-b", "urn:sb:test:entity-e")]
    v["context"]["lists"] = [x.replace("clients-6", "clients-3") for x in v["context"]["lists"]]
    h = _held.load(v, REPO)
    assert not any(x["list"] == "entity-clients" for x in h.lists)
    assert [ls.authority for ls in h.listings_of("urn:sb:test:client-v")] == ["urn:sb:test:authority-a"]
    # Not held either when no trusted authority lists the entity at all.
    v["context"]["lists"] = [x for x in v["context"]["lists"] if "authority-b" not in x]
    assert not any(x["list"] == "entity-clients" for x in _held.load(v, REPO).lists)
