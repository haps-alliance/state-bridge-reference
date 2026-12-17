"""The platform every suite stands on: the generator's suites, kinds and derived objects, the placeholders, the
envelope checks, the verifier's defaults and dispatch, and the traceability checks that read the manifest."""
from __future__ import annotations

import copy
import hashlib
import json

import pytest

from conftest import REPO, check, edit, reasons, trace
from protocol_helpers import VREL, WORLD, copy_tree, world_pki
from sbtools import certcheck, jws, pki as pkimod
from sbtools.ids import det_uuid
from sbtools.generate import KINDS, SUITES, Builder, generate, write
from sbtools.paths import vectors_dir
from sbtools.schemas import Schemas
from sbtools.verifier import DISPATCH, compare, compute, envelope, held as _held, lists, ois
from sbtools.world import PlaceholderError, resolve

AQ = json.loads((REPO / VREL / "suites" / "aq" / "cases.json").read_text(encoding="utf-8"))
BUILT = pkimod.build(WORLD["pki"])
SCHEMAS = Schemas(REPO)
T = WORLD["time"]
AQ_TRACE = "spec/06-area-query.md"
LIST_AS = {"issuer": "urn:sb:test:authority-a", "list": "data-clients"}


def put_suite(root, name: str, cases: list[dict], **extra) -> None:
    data = {"suite": name, "prefix": SUITES[name], "contexts": AQ["contexts"], "requests": AQ["requests"],
            "expected_defaults": AQ["expected_defaults"], **extra, "cases": cases}
    path = root / VREL / "suites" / name / "cases.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def case(suite: str, n: int, kind: str = "area-query", role: str = "ois", **kw) -> dict:
    base = {"id": f"{SUITES[suite]}-{n:03d}", "title": "test only", "role": role, "kind": kind, "covers": [],
            "context": "base", "request": {"base": "q-xaaa"}, "expected": {}}
    base.update(kw)
    return base


def vector_in(files: dict, suite: str, n: int) -> dict:
    return json.loads(files[f"{VREL}/suites/{suite}/{SUITES[suite]}-{n:03d}.json"])


def body_claims(vector: dict) -> dict:
    return jws.parse(vector["input"]["body"]).claims


def fixture_text(rel: str) -> str:
    return (vectors_dir(REPO) / rel).read_text(encoding="utf-8").strip()


def authority_a_key():
    return certcheck.load_certificate((vectors_dir(REPO) / "pki" / pkimod.cert_file("authority-a")).read_bytes()).public_key()


@pytest.fixture
def kit(tmp_path):
    return copy_tree(tmp_path / "repo")


# Suites

def test_every_suite_with_cases_is_built(kit):
    put_suite(kit, "ver", [case("ver", 1)])
    manifest = json.loads(generate(kit)[f"{VREL}/manifest.json"])
    present = {p.name for p in (kit / VREL / "suites").iterdir() if (p / "cases.json").is_file()}
    assert list(manifest["suites"]) == [s for s in SUITES if s in present] and "ver" in present
    assert manifest["suites"]["ver"] == {"prefix": "TV-VER"}
    assert "TV-VER-001" in [v["id"] for v in manifest["vectors"]]


def test_unknown_suite_folder_is_refused(kit):
    zz = kit / VREL / "suites" / "zz"
    zz.mkdir()
    (zz / "cases.json").write_text(json.dumps({"suite": "zz", "prefix": "TV-ZZ", "cases": []}), encoding="utf-8")
    with pytest.raises(ValueError):
        generate(kit)


def test_case_id_must_match_its_prefix(kit):
    cases = copy.deepcopy(AQ["cases"])
    cases.append(case("aq", 1, id="TV-XX-001"))
    put_suite(kit, "aq", cases)
    with pytest.raises(ValueError):
        generate(kit)
    cases[-1]["id"] = cases[0]["id"]  # a repeated ID
    put_suite(kit, "aq", cases)
    with pytest.raises(ValueError):
        generate(kit)


def test_suite_and_prefix_must_agree_with_the_table(kit):
    put_suite(kit, "ver", [case("ver", 1)], prefix="TV-AUTH")
    with pytest.raises(ValueError):
        generate(kit)


def test_kind_and_role_must_agree(kit):
    put_suite(kit, "ver", [case("ver", 1, kind="check-in", role="ois")])
    with pytest.raises(ValueError):
        generate(kit)
    put_suite(kit, "ver", [case("ver", 1, kind="nonsense")])
    with pytest.raises(ValueError):
        generate(kit)
    missing = case("ver", 1)
    del missing["kind"]
    put_suite(kit, "ver", [missing])
    with pytest.raises(ValueError):
        generate(kit)


def test_http_kinds_post_to_their_paths(kit):
    wanted = {"area-query": ("ois", "/statebridge/v0/area-queries"), "id-query": ("ois", "/statebridge/v0/identification-queries"),
              "check-in": ("client", "/statebridge/v0/check-ins"), "fault-report": ("ois", "/statebridge/v0/fault-reports")}
    assert {k for k, v in KINDS.items() if v.http_path} == set(wanted)
    cases = []
    for n, (kind, (role, _)) in enumerate(wanted.items(), 1):
        cases.append(case("ver", n, kind=kind, role=role, request={"signer": "client-v", "claims": {"x": 1}}))
        cases.append(case("ver", n + 10, kind=kind, role=role, request={"signer": "client-v", "claims": {"x": 1}},
                          http={"content_type": "text/plain", "remote_address": "203.0.113.9", "path": "/other"}))
    put_suite(kit, "ver", cases)
    files = generate(kit)
    for n, (kind, (role, path)) in enumerate(wanted.items(), 1):
        v = vector_in(files, "ver", n)
        assert v["input"]["method"] == "POST" and v["input"]["path"] == path, kind
        assert v["input"]["content_type"] == "application/jose" and v["input"]["remote_address"] == "198.51.100.7"
        assert jws.parse(v["input"]["body"]).claims == {"x": 1}
        o = vector_in(files, "ver", n + 10)["input"]
        assert (o["content_type"], o["remote_address"], o["path"]) == ("text/plain", "203.0.113.9", "/other")



def test_http_kinds_need_a_remote_address(kit):
    """The receiver's per-address rate needs the sender's address (SB-0626, SB-0552): a vector without one is refused."""
    no_address = copy.deepcopy(AQ["contexts"]["base"])
    del no_address["remote_address"]
    put_suite(kit, "ver", [case("ver", 1, kind="check-in", role="client", context="bare")],
              contexts={**AQ["contexts"], "bare": no_address})
    with pytest.raises(ValueError, match="remote_address"):
        generate(kit)
    put_suite(kit, "ver", [case("ver", 1, kind="check-in", role="client", context="bare",
                                http={"remote_address": "203.0.113.9"})],
              contexts={**AQ["contexts"], "bare": no_address})
    assert vector_in(generate(kit), "ver", 1)["input"]["remote_address"] == "203.0.113.9"


def test_derived_statement_pins_a_suite_map(kit):
    """A suite's own boundary map is registered before its derived objects, so a derived statement can pin it, and the
    pin counts at the hash the receiver configured (SB-0536)."""
    statement = {"from": "state-a-statement-7", "set": {"seq": 10, "boundary_maps": [
        {"version": "bm-9", "url": "https://maps.example.test/boundary-maps/bm-9.json", "sha256": "$sha256:boundary-map:own-map"}]}}
    states = copy.deepcopy(AQ["contexts"]["base"]["states"])
    states[0]["statements"] = ["state-a-pins-own-map"]
    put_suite(kit, "ver", [case("ver", 1, context_set={"boundary_maps": {"bm-1": "bm-1", "bm-9": "own-map"}, "states": states})],
              boundary_maps={"own-map": {"version": "bm-9", "regions": ["XAAA"]}},
              derived={"state-a-pins-own-map": statement})
    files = generate(kit)
    write(files, kit)
    map_bytes = files[f"{VREL}/fixtures/derived/ver/own-map.map.json"]
    claims = json.loads(files[f"{VREL}/fixtures/derived/ver/state-a-pins-own-map.claims.json"])
    assert claims["boundary_maps"][0]["sha256"] == jws.b64url(hashlib.sha256(map_bytes).digest())
    vector = vector_in(files, "ver", 1)
    held = _held.load(vector, kit)
    assert held.counting_pins(held.statements["urn:sb:test:authority-a"]) == ["bm-9"]


def test_request_fixture_is_taken_as_is(kit):
    put_suite(kit, "ver", [
        case("ver", 1, kind="check-in", role="client", request={"fixture": "C1"}),
        case("ver", 2, kind="list", role="client", request={"fixture": "authority-a-clients-12"},
             fetched_from="https://authority-a.example.test/clients.jws", **{"as": LIST_AS}),
    ])
    files = generate(kit)
    # C1 is an authorization: signing its claims again as a check-in would change the typ, and so the bytes.
    assert vector_in(files, "ver", 1)["input"]["body"] == fixture_text("fixtures/authorizations/C1.jws")
    assert vector_in(files, "ver", 2)["input"]["body"] == fixture_text("fixtures/lists/authority-a-clients-12.jws")


def test_set_indexes_lists(kit):
    put_suite(kit, "ver", [case("ver", 1), case("ver", 2, request={"base": "q-xaaa", "set": {"authorizations.1": "$jws:D3"}})])
    files = generate(kit)
    plain, changed = (body_claims(vector_in(files, "ver", n))["authorizations"] for n in (1, 2))
    assert len(plain) == len(changed) and plain[1] != changed[1]
    assert changed[1] == fixture_text("fixtures/authorizations/D3.jws")
    assert [a for i, a in enumerate(changed) if i != 1] == [a for i, a in enumerate(plain) if i != 1]


def test_derived_signed_object(kit):
    put_suite(kit, "ver", [case("ver", 1, request={"base": "q-xaaa", "set": {"authorizations": ["$jws:C1-other"]}})],
              derived={"C1-other": {"from": "C1", "set": {"purpose": "other"}}})
    files = generate(kit)
    stem = f"{VREL}/fixtures/derived/ver/C1-other"
    text = files[stem + ".jws"].decode("ascii").strip()
    parsed = jws.parse(text)
    assert jws.verify(parsed, authority_a_key())
    c1 = json.loads(fixture_text("fixtures/authorizations/C1.claims.json"))
    assert c1["purpose"] != "other" and parsed.claims["purpose"] == "other"
    assert {k: v for k, v in parsed.claims.items() if k != "purpose"} == {k: v for k, v in c1.items() if k != "purpose"}
    assert json.loads(files[stem + ".claims.json"]) == parsed.claims
    assert body_claims(vector_in(files, "ver", 1))["authorizations"] == [text]


def test_derived_tamper_and_raw(kit):
    put_suite(kit, "ver", [case("ver", 1, request={"base": "q-xaaa", "set": {"authorizations": ["$jws:bad-sig", "$jws:junk", "$jws:long"]}})],
              derived={"bad-sig": {"from": "C1", "tamper": "flip-signature"}, "junk": {"raw": "not.a.jws"},
                       "long": {"raw": {"$repeat_string": {"text": "ab", "count": 3}}}})
    files = generate(kit)
    c1 = jws.parse(fixture_text("fixtures/authorizations/C1.jws"))
    bad = jws.parse(files[f"{VREL}/fixtures/derived/ver/bad-sig.jws"].decode("ascii").strip())
    assert jws.verify(c1, authority_a_key()) and not jws.verify(bad, authority_a_key())
    assert bad.claims == c1.claims
    assert body_claims(vector_in(files, "ver", 1))["authorizations"][1:] == ["not.a.jws", "ababab"]
    assert not [p for p in files if "/derived/ver/junk" in p or "/derived/ver/long" in p]


def test_derived_names_are_scoped(kit):
    put_suite(kit, "ci", [case("ci", 1)], derived={"only-in-ci": {"from": "C1", "set": {"purpose": "other"}}})
    put_suite(kit, "ver", [case("ver", 1, request={"base": "q-xaaa", "set": {"authorizations": ["$jws:only-in-ci"]}})])
    with pytest.raises(PlaceholderError):
        generate(kit)


def test_derived_name_must_be_new(kit):
    for world_name in ("C1", "authority-a-clients-12", "client-v", "bm-1", "base"):
        put_suite(kit, "ver", [case("ver", 1)], derived={world_name: {"from": "C1", "set": {"purpose": "other"}}})
        with pytest.raises(ValueError):
            generate(kit)


def test_x5c_and_x5t_placeholders(kit):
    put_suite(kit, "ver", [case("ver", 1, request={
        "base": "q-xaaa", "signer": "client-v",
        "header": {"x5c": "$x5c:client-v-expired", "x5t#S256": "$x5t:client-v-expired"}})])
    header = jws.parse(vector_in(generate(kit), "ver", 1)["input"]["body"]).header
    expired, live = BUILT.identities["client-v-expired"], BUILT.identities["client-v"]
    assert header["x5c"] == expired.x5c and header["x5t#S256"] == expired.thumbprint
    assert header["x5c"] != live.x5c and header["x5t#S256"] != live.thumbprint
    with pytest.raises(PlaceholderError):
        resolve("$x5c:nobody", Builder(REPO).ctx())
    with pytest.raises(PlaceholderError):
        resolve("$x5t:nobody", Builder(REPO).ctx())


def test_path_placeholder(kit):
    ctx = Builder(REPO).ctx()
    assert resolve("$path:list:authority-a-clients-12", ctx) == "fixtures/lists/authority-a-clients-12.jws"
    assert resolve("$path:cert:root-ca", ctx) == "pki/TEST-ONLY-root-ca.cert.pem"
    for bad in ("$path:list:nope", "$path:nope:x", "$path:derived:nope"):
        with pytest.raises(PlaceholderError):
            resolve(bad, ctx)
    put_suite(kit, "ver", [case("ver", 1, context_set={"note": "$path:derived:C1-other"})],
              derived={"C1-other": {"from": "C1", "set": {"purpose": "other"}}})
    assert vector_in(generate(kit), "ver", 1)["context"]["note"] == "fixtures/derived/ver/C1-other.jws"


def test_vector_paths_are_relative(kit):
    put_suite(kit, "ver", [case("ver", 1, context_set={
        "lists": ["authority-a-clients-12", "own-list"], "fleet": "own-fleet",
        "boundary_maps": {"bm-1": "own-map", "bm-0": "bm-0"}, "states": [
            {"code": "xa", "authorities": ["urn:sb:test:authority-a"], "statements": ["state-a-statement-7"],
             "anchors": ["root-ca"], "cas": ["$subject:state-a-ca"]}]})],
        derived={"own-list": {"from": "authority-a-clients-12", "set": {"seq": 99}}},
        fleets={"own-fleet": copy.deepcopy(WORLD["fleets"]["base"])},
        boundary_maps={"own-map": {"version": "bm-9", "regions": ["XAAA"]}})
    write(generate(kit), kit)
    root = vectors_dir(kit)
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["vectors"]
    for entry in manifest["vectors"]:
        assert not entry["file"].startswith("spec/") and (root / entry["file"]).is_file()
        context = json.loads((root / entry["file"]).read_text(encoding="utf-8"))["context"]
        paths = [*context.get("trust_anchors", []), *context.get("crls", []), *context.get("lists", []),
                 *context.get("boundary_maps", {}).values(), *([context["fleet"]] if "fleet" in context else [])]
        for unit in context.get("states", []):
            paths += unit["statements"] + unit["anchors"]
        assert paths
        for p in paths:
            assert not p.startswith("spec/") and (root / p).is_file(), (entry["id"], p)
    own = json.loads((root / "suites" / "ver" / "TV-VER-001.json").read_text(encoding="utf-8"))["context"]
    assert own["lists"][1] == "fixtures/derived/ver/own-list.jws" and own["fleet"] == "fixtures/derived/ver/own-fleet.fleet.json"
    assert own["boundary_maps"]["bm-1"] == "fixtures/derived/ver/own-map.map.json"


def test_generator_writes_only_under_spec(tmp_path):
    with pytest.raises(ValueError):
        write({"spec/test-vectors/ok.txt": b"", "tools/x.txt": b""}, tmp_path)
    assert not any(tmp_path.iterdir())
    with pytest.raises(ValueError):
        write({"../x.txt": b""}, tmp_path)


def test_basis_is_copied(kit):
    put_suite(kit, "ver", [case("ver", 1, basis="SB-0601: a reason."), case("ver", 2)])
    files = generate(kit)
    with_basis, without = vector_in(files, "ver", 1), vector_in(files, "ver", 2)
    assert with_basis["basis"] == "SB-0601: a reason." and "basis" not in without
    keys = ["id", "title", "role", "kind", "covers", "basis", "time", "input", "context", "expected"]
    assert list(with_basis) == keys
    assert list(without) == [k for k in keys if k != "basis"]


def test_manifest_gives_role_and_kind(kit):
    put_suite(kit, "ver", [case("ver", 1, kind="list", role="client", request=None, fetched_from="https://x.example.test/l", **{"as": LIST_AS}),
                           case("ver", 2, kind="check-in-plan", role="ois", request=None)])
    files = generate(kit)
    manifest = json.loads(files[f"{VREL}/manifest.json"])
    assert [v["id"] for v in manifest["vectors"]] == sorted(v["id"] for v in manifest["vectors"])
    assert vector_in(files, "ver", 1)["input"]["body"] is None and vector_in(files, "ver", 2)["input"] == {}
    assert any(v["kind"] == "check-in-plan" for v in manifest["vectors"])
    for entry in manifest["vectors"]:
        vector = json.loads(files[f"{VREL}/{entry['file']}"])
        assert (entry["role"], entry["kind"], entry["covers"]) == (vector["role"], vector["kind"], vector["covers"])
        assert list(entry) == ["id", "suite", "role", "kind", "file", "covers"]


def test_boundary_map_and_receipt_kinds(kit):
    put_suite(kit, "ver", [
        case("ver", 1, kind="boundary-map", role="ois", request=None, map="bm-1", fetched_from="https://x.example.test/bm"),
        case("ver", 2, kind="receipt", role="ois", answered_from="https://ois-x.example.test",
             request={"signer": "client-v", "claims": {"jti": "$request_jti"}},
             response={"signer": "ois-x", "status": 202, "claims": {"request": {"sha256": "$sha256:request"}}}),
    ])
    files = generate(kit)
    assert vector_in(files, "ver", 1)["input"]["body"] == files[f"{VREL}/fixtures/boundary-maps/bm-1.json"].decode("utf-8")
    receipt = vector_in(files, "ver", 2)["input"]
    assert receipt["response"]["status"] == 202 and receipt["response"]["content_type"] == "application/jose"
    assert jws.parse(receipt["response"]["body"]).header["typ"] == "sb-check-in-receipt+jwt"
    assert jws.parse(receipt["request"]).header["typ"] == "sb-check-in+jwt"


# Verifier

def test_every_kind_is_dispatched():
    for kind, k in KINDS.items():
        for role in k.roles:
            assert (role, kind) in DISPATCH, (role, kind)
    assert set(DISPATCH) == {(role, kind) for kind, k in KINDS.items() for role in k.roles}
    with pytest.raises(ValueError):
        compute({"role": "ois", "kind": "nonsense", "context": {}}, REPO)
    with pytest.raises(ValueError):
        compute({"role": "client", "kind": "area-query", "context": {}}, REPO)


def sign_query(**override) -> str:
    return BUILT.sign("client-v", "sb-area-query+jwt", {"a": 1}, override or None)


def test_envelope_read():
    assert envelope.read(sign_query(), "sb-area-query+jwt", SCHEMAS) is not None
    assert envelope.read(fixture_text("fixtures/authorizations/C1.jws"), "sb-authorization+jwt", SCHEMAS) is not None
    assert envelope.read(sign_query(crit=["exp"]), "sb-area-query+jwt", SCHEMAS) is None
    assert envelope.read(sign_query(), "sb-id-query+jwt", SCHEMAS) is None  # a wrong typ
    assert envelope.read(sign_query(alg="ES512"), "sb-area-query+jwt", SCHEMAS) is None
    assert envelope.read("not a jws", "sb-area-query+jwt", SCHEMAS) is None
    assert envelope.read("", "sb-area-query+jwt", SCHEMAS) is None


def test_envelope_times_and_replay():
    assert not envelope.skewed(T - 30, T) and envelope.skewed(T - 31, T)
    assert not envelope.skewed(T + 30, T) and envelope.skewed(T + 31, T)
    seen = [{"jti": "j", "at": T - 65}, {"jti": "other", "at": T}]
    assert envelope.replayed("j", seen, T)
    assert not envelope.replayed("j", [{"jti": "j", "at": T - 66}], T)
    assert not envelope.replayed("j", [{"jti": "j", "at": T + 1}], T)  # recorded in the future: not a replay
    assert not envelope.replayed("new", seen, T)
    assert envelope.too_large("x" * 256_001) and not envelope.too_large("x" * 256_000)
    assert envelope.too_large("é" * 128_001) and not envelope.too_large("é" * 128_000)


def test_envelope_version_status():
    supported = [{"core": "0.0"}]
    assert envelope.version_status("0.0", supported) == "malformed"
    assert envelope.version_status({"core": "1.0"}, supported) == "unsupported-version"
    assert envelope.version_status({"core": "0.0"}, supported) is None
    assert envelope.version_status({"core": "0.3"}, supported) is None
    assert envelope.version_status({}, supported) == "unsupported-version"


def test_envelope_refusal_and_class():
    assert envelope.class_of("malformed") == "fix" and envelope.class_of("rate-limited") == "wait"
    assert envelope.class_of("unauthenticated") == "stop"
    assert envelope.refusal("malformed", 400, False, gate=2) == {
        "outcome": "refused", "status": 400, "code": "malformed", "signed": False, "class": "fix", "gate": 2}
    assert "gate" not in envelope.refusal("malformed", 400, False)
    assert envelope.refusal("malformed", 400, False, step=3, time=5)["step"] == 3


def test_envelope_thumbprint():
    live, expired = BUILT.identities["client-v"], BUILT.identities["client-v-expired"]
    assert envelope.thumbprint_matches({"x5c": live.x5c, "x5t#S256": live.thumbprint})
    assert not envelope.thumbprint_matches({"x5c": live.x5c, "x5t#S256": expired.thumbprint})
    assert not envelope.thumbprint_matches({"x5c": ["!!not base64!!"], "x5t#S256": live.thumbprint})


def test_held_needs_no_fleet():
    h = _held.load({"context": {"time": T}}, REPO)
    assert h.fleet == {"operators": [], "flights": [], "cooperative_zones": []}
    assert (h.crls, h.lists, h.states, h.boundary_maps, h.anchors, h.statements) == ([], [], [], {}, [], {})
    h.fleet["operators"].append("x")  # the default is not shared between loads
    assert _held.load({"context": {"time": T}}, REPO).fleet["operators"] == []


def test_held_reads_through_vectors_dir(tmp_path):
    kit_root = copy_tree(tmp_path / "repo")
    assert not (kit_root / "pki").exists() and not (kit_root / "fixtures").exists()
    vector = json.loads((kit_root / VREL / "suites" / "aq" / "TV-AQ-001.json").read_text(encoding="utf-8"))
    h = _held.load(vector, kit_root)
    assert h.anchors and h.lists and h.fleet["flights"] and h.statements
    assert b"BEGIN CERTIFICATE" in h.read("pki/TEST-ONLY-root-ca.cert.pem")


def test_compare_new_keys():
    a, b = {"client": "a", "addresses": ["u"]}, {"client": "b", "addresses": ["v"]}
    for key in ("check_ins", "check_outs", "allowed_by", "unauthorized", "fault_reports"):
        assert compare({key: [a, b]}, {key: [b, a]}) == [], key
        assert compare({key: [a, b]}, {key: [a]}) != [], key
    assert compare({"results": [a, b]}, {"results": [a, b]}) == []
    assert compare({"results": [a, b]}, {"results": [b, a]}) != []


# Traceability and the vectors check

def set_covers(root, covers: list[str]) -> None:
    path = root / VREL / "manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    manifest["vectors"][0]["covers"] = covers
    path.write_text(json.dumps(manifest), encoding="utf-8")


def test_trace_two_way_only_when_strict(good):
    assert trace(good, "--strict") == (0, "")  # the good tree agrees both ways
    set_covers(good, ["SB-0601", "SB-0602", "SB-0603"])  # SB-0603 does not list TV-AQ-001
    assert trace(good) == (0, "")
    rc, out = trace(good, "--strict")
    assert rc == 1 and reasons(out) == {"covers-not-listed"}, out
    set_covers(good, ["SB-0601"])  # SB-0602 lists TV-AQ-001, which does not cover it
    assert trace(good) == (0, "")
    rc, out = trace(good, "--strict")
    assert rc == 1 and reasons(out) == {"listed-not-covered"}, out


def test_trace_unknown_requirement(good):
    set_covers(good, ["SB-0601", "SB-0602", "SB-9999"])
    for args in ((), ("--strict",)):
        rc, out = trace(good, *args)
        assert rc == 1 and "unknown-requirement" in reasons(out) and "SB-9999" in out, out


def test_trace_write_verified(good):
    edit(good, AQ_TRACE, "*Verified by: TV-AQ-001*", "*Verified by: TV-AQ (planned)*")  # SB-0601
    set_covers(good, ["SB-0601", "SB-0602", "SB-0603"])  # SB-0603 is marked not testable
    before = (good / AQ_TRACE).read_text(encoding="utf-8")
    constants = ("--constants", str(good / "constants.py"))
    rc, out = check("traceability", good, "--write-verified", *constants)
    after = (good / AQ_TRACE).read_text(encoding="utf-8")
    assert rc == 0 and out.count("\n") == 2, out
    assert "SB-0601: TV-AQ (planned) -> TV-AQ-001" in out and "conflict SB-0603" in out, out
    assert "*Verified by: not testable by vector (caching is private to the receiver)*" in after
    changed = [(a, b) for a, b in zip(before.splitlines(), after.splitlines()) if a != b]
    assert changed == [("*Source: design 6.1–6.2; TS-5* · *Verified by: TV-AQ (planned)*",
                        "*Source: design 6.1–6.2; TS-5* · *Verified by: TV-AQ-001*")]
    # a requirement that lists a vector which does not cover it is reported and left
    set_covers(good, ["SB-0602"])
    rc, out = check("traceability", good, "--write-verified", *constants)
    assert rc == 0 and "uncovered SB-0601" in out and "conflict" not in out, out
    assert (good / AQ_TRACE).read_text(encoding="utf-8") == after


def test_vectors_unknown_suite_option():
    rc, out = check("vectors", REPO, "--suite", "zz")
    assert rc == 2 and "zz" in out, out
    assert check("vectors", REPO, "--suite", "aq") == (0, "")


# Platform for wave 2: the exception of SB-1022, `$cert:` and gate 6's signed refusals

AQ_DIR = REPO / VREL / "suites" / "aq"


def aq_vector(n: int) -> dict:
    return json.loads((AQ_DIR / f"TV-AQ-{n:03d}.json").read_text(encoding="utf-8"))


def aq_held(n: int = 1):
    vector = aq_vector(n)
    return vector, _held.load(vector, REPO)


def use_crl_119(held) -> None:
    """State A's CA under its CRL 119 (serial 209 with an invalidity date at 08:00, 210 without, 211 on hold)."""
    crl = BUILT.crls["state-a-ca-119"]
    held.crls = [c for c in held.crls if c.issuer != crl.issuer] + [crl]


def c1_signed_by(signer: str) -> str:
    claims = json.loads((vectors_dir(REPO) / "fixtures" / "authorizations" / "C1.claims.json").read_text(encoding="utf-8"))
    return BUILT.sign(signer, ois.AUTH_TYP, claims)


def record(compact: str, first_verified: int) -> list[dict]:
    return [{"authorization": compact, "first_verified": first_verified}]


def test_first_verified_before_the_date_counts():
    """SB-1022: the invalidity date of authority-a-compromised is 08:00; first verified at 07:00 counts, at 09:00 not."""
    compact = c1_signed_by("authority-a-compromised")
    _, held = aq_held()
    use_crl_119(held)
    assert ois.examine(held, 0, compact).reason == "revoked", "no record: revoked"
    held.context["verified_authorizations"] = record(compact, T - 25200)
    assert ois.examine(held, 0, compact).reason is None, "first verified at 07:00, before the date"
    held.context["verified_authorizations"] = record(compact, T - 18000)
    assert ois.examine(held, 0, compact).reason == "revoked", "first verified at 09:00, after the date"


def test_no_date_never_counts():
    """SB-1023: with no invalidity date, a record at 07:00 saves nothing."""
    compact = c1_signed_by("authority-a-revoked")
    _, held = aq_held()
    use_crl_119(held)
    held.context["verified_authorizations"] = record(compact, T - 25200)
    assert ois.examine(held, 0, compact).reason == "revoked"


def test_record_matched_by_jws():
    """SB-1022: the record names a compact JWS; another JWS with the same jti is not this authorization."""
    compact = c1_signed_by("authority-a-compromised")
    other = c1_signed_by("authority-a")
    assert other != compact and jws.parse(other).claims["jti"] == jws.parse(compact).claims["jti"]
    _, held = aq_held()
    use_crl_119(held)
    held.context["verified_authorizations"] = record(other, T - 25200)
    assert ois.examine(held, 0, compact).reason == "revoked"


def test_delegation_record_counts():
    """SB-1022 with SB-0355: D1 is signed by Entity E, whose certificate State A's CRL 118 revokes with an invalidity
    date at 08:00, and the OIS first verified D1 at 07:00. The query is answered over [C1, D1]: the signer check of
    the delegation (examine) and its second check against the CAs the parent's list names (check_chains) both excuse it.
    The CRL is swapped after loading, so that Entity E's revocation list stays held, as a copy fetched before the date
    (SB-1022): lists.load_held gives a held list no fetch time and would drop it, so this case cannot be a vector yet."""
    vector, held = aq_held(1)
    world = world_pki()
    issue = next(c for c in world["crls"] if c["issuer"] == "state-a-ca" and c["number"] == 118)
    issue["revoked"] = [{"serial": 202, "reason": "key_compromise", "revoked_at": "2026-11-02T11:00:00Z",
                         "invalidity_date": "2026-11-02T08:00:00Z"}]
    crl = pkimod.build(world).crls["state-a-ca"]
    held.crls = [c for c in held.crls if c.issuer != crl.issuer] + [crl]  # State A's entry only: the root's, State B's and the trial CA's are kept
    delegation = jws.parse(vector["input"]["body"]).claims["authorizations"][1]
    assert jws.parse(delegation).claims["iss"] == "urn:sb:test:entity-e"
    held.context["verified_authorizations"] = record(delegation, held.time - 25200)
    out = ois.compute_ois(vector, held)
    assert out["outcome"] == "accepted"
    assert [c["authorizations"] for c in out["chains"]] == [[det_uuid("C1"), det_uuid("D1")]]
    assert out["warnings"] == []
    held.context["verified_authorizations"] = record(delegation, held.time - 18000)
    refused = ois.compute_ois(vector, held)
    assert refused["outcome"] == "refused" and refused["status"] == 403, "first verified at 09:00: not excused"


def swap_crls(held, world: dict, *names: str) -> None:
    """Put the named CRL issues of a PKI built from `world` into `held.crls`, in place of their issuers' own."""
    built = pkimod.build(world)
    for name in names:
        held.crls = [c for c in held.crls if c.issuer != built.crls[name].issuer] + [built.crls[name]]


def test_earliest_date_governs():
    """SB-1022: the root's CRL revokes State A's CA (serial 2) with an invalidity date at 06:00, and State A's CRL revokes
    authority-a-compromised (serial 209) with 08:00. The earliest, 06:00, governs: recorded at 07:00, the authorization
    is revoked; recorded at 05:00, it counts. Mutation: `max` in place of `min` in `certcheck.excused_check`."""
    world = world_pki()
    root = next(c for c in world["crls"] if c.get("name") == "root-ca-4")
    root["revoked"][0]["invalidity_date"] = "2026-11-02T06:00:00Z"
    compact = c1_signed_by("authority-a-compromised")
    _, held = aq_held()
    swap_crls(held, world, "root-ca-4", "state-a-ca-119")
    held.context["verified_authorizations"] = record(compact, T - 25200)
    assert ois.examine(held, 0, compact).reason == "revoked", "recorded at 07:00, after the earliest date, 06:00"
    held.context["verified_authorizations"] = record(compact, T - 32400)
    assert ois.examine(held, 0, compact).reason is None, "recorded at 05:00, before every date"


def test_one_undated_entry_refuses():
    """SB-1023: the root's CRL revokes State A's CA with no invalidity date, State A's CRL revokes 209 with 08:00:
    recorded at 07:00, the authorization is revoked. Mutation: `all(d is None ...)` in place of `any(d is None ...)`
    in `certcheck.excused_check`."""
    compact = c1_signed_by("authority-a-compromised")
    _, held = aq_held()
    swap_crls(held, world_pki(), "root-ca-4", "state-a-ca-119")
    held.context["verified_authorizations"] = record(compact, T - 25200)
    assert ois.examine(held, 0, compact).reason == "revoked"


def test_earliest_record_counts():
    """SB-1022: two records of the same compact JWS, at 09:00 and 07:00: the earliest counts. Mutation: `max` in place
    of `min` in `Held.first_verified`."""
    compact = c1_signed_by("authority-a-compromised")
    _, held = aq_held()
    use_crl_119(held)
    held.context["verified_authorizations"] = record(compact, T - 18000) + record(compact, T - 25200)
    assert ois.examine(held, 0, compact).reason is None


def test_record_at_the_date_refuses():
    """SB-1022 says “before”: recorded exactly at 08:00, the invalidity date, the authorization is revoked. Mutation:
    `<=` in place of `<` in `certcheck.excused_check` (`first_verified < min(dates)`)."""
    compact = c1_signed_by("authority-a-compromised")
    _, held = aq_held()
    use_crl_119(held)
    held.context["verified_authorizations"] = record(compact, T - 21600)
    assert ois.examine(held, 0, compact).reason == "revoked"


def test_hold_follows_the_date():
    """SB-1015 with SB-1022, SB-0533: a certificate on hold counts as revoked while listed, so the compromise date
    applies to it. State A's CRL puts authority-a-compromised on hold, with an invalidity date at 08:00. Authorization:
    recorded at 07:00 counts, at 09:00 is revoked. List copy: fetched at 07:00 no failure, at 09:00 signer-revoked.
    Mutation: `r.hold or` put back in `lists._signer_over_time` (with `Revoked.hold` restored)."""
    world = world_pki()
    entry = next(c for c in world["crls"] if c.get("name") == "state-a-ca-119")["revoked"][0]
    assert entry["serial"] == 209 and entry["invalidity_date"] == "2026-11-02T08:00:00Z"
    entry["reason"] = "certificate_hold"
    compact = c1_signed_by("authority-a-compromised")
    _, held = aq_held()
    swap_crls(held, world, "state-a-ca-119")
    held.context["verified_authorizations"] = record(compact, T - 25200)
    assert ois.examine(held, 0, compact).reason is None, "recorded at 07:00, before the date"
    held.context["verified_authorizations"] = record(compact, T - 18000)
    assert ois.examine(held, 0, compact).reason == "revoked", "recorded at 09:00, after the date"
    # The list check: one revoked entry, the hold.
    v = json.loads((AQ_DIR.parent / "list" / "TV-LIST-017.json").read_text(encoding="utf-8"))
    lheld = _held.load(v, REPO)
    swap_crls(lheld, world, "state-a-ca-119")
    parsed = jws.parse((vectors_dir(REPO) / "fixtures" / "derived" / "list" / "revocations-31-compromised-key.jws").read_text(encoding="ascii").strip())
    ca = BUILT.identities["state-a-ca"].cert.subject.rfc4514_string()
    signer = lists._check_signer(lheld, parsed, "urn:sb:test:authority-a", lheld.anchors, [ca])
    assert signer.ok and len(signer.revoked) == 1 and signer.revoked[0].invalidity == T - 21600
    assert lists._signer_over_time(lheld, signer, T - 25200) is None
    assert lists._signer_over_time(lheld, signer, T - 18000) == "signer-revoked"


def test_cert_placeholder():
    """`$cert:` is one certificate, the identity's own, where `$x5c:` is its chain."""
    index = json.loads((vectors_dir(REPO) / "pki" / "pki.json").read_text(encoding="utf-8"))
    first = {i["name"]: i["x5c"][0] for i in index["identities"]}
    out = resolve(["$cert:client-v", "$cert:state-a-ca", "$cert:root-ca"], Builder(REPO).ctx())
    assert out == [first["client-v"], first["state-a-ca"], first["root-ca"]]
    assert all(isinstance(x, str) for x in out)
    with pytest.raises(PlaceholderError):
        resolve("$cert:nobody", Builder(REPO).ctx())


def test_gate_6_refusals_carry_relied_on():
    """SB-0907, SB-0682: gate 3 consulted the list naming the issuer and gate 4 the CRLs before gate 6 refuses."""
    expected = {
        "authority_statements": [],
        "client_lists": [{"issuer": "urn:sb:test:authority-a", "seq": 12}],
        "revocation_lists": [],
        "crls": [{"issuer": BUILT.identities["state-a-ca"].cert.subject.rfc4514_string(), "number": 118},
                 {"issuer": BUILT.identities["root-ca"].cert.subject.rfc4514_string(), "number": 3}],
    }
    for n, code in ((16, "too-complex"), (62, "malformed")):
        vector, held = aq_held(n)
        out = ois.compute_ois(vector, held)
        assert out["outcome"] == "refused" and out["code"] == code and out["signed"] and out["gate"] == 6, n
        assert out["relied_on"] == expected, f"TV-AQ-{n:03d}"


def test_client_context_placeholders_resolved(kit):
    """A placeholder in an answer case's client_context is resolved, as in every other context key."""
    put_suite(kit, "ver", [case("ver", 1, kind="area-answer", role="client", context="answer",
                                response={"base": "a-f1"},
                                client_context={"answered_from": "https://ois-x.example.test", "seen": ["$flight:F1"]})],
              responses=AQ["responses"])
    vector = json.loads(generate(kit)[f"{VREL}/suites/ver/TV-VER-001.json"])
    assert vector["context"]["seen"] == [det_uuid("flight:F1")]
    assert vector["input"]["answered_from"] == "https://ois-x.example.test"


def test_a_string_sb_ver_is_no_supported_version():
    """A list whose sb_ver is not a version is not of a supported core major; it never crashes the check."""
    from sbtools.verifier import lists
    _, held = aq_held()
    assert lists._core_supported(held, "0.0") is False
    assert lists._core_supported(held, {"core": "0.9"}) is True
