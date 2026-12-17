"""Decision 0066, the first part: the comparison rule, the CRLs a signed message relies on, a request that names the OIS asked,
a CRL that is its CA's by name and key, a member name twice, an error that is not what it claims to be, a polygon that is not
one, an operator the OIS no longer answers for, the fleet file, and the contexts of some client vectors.

Each `check_*` function states, from the requirement it names (SB-0262, SB-0341, SB-0602, SB-0662, SB-0682, SB-0907, SB-0917,
SB-5102, SB-5506, SB-5600 and the vectors' README), what must hold of the vectors or of the tools: written from the requirement and
from the test world, not from what the verifier prints. A test runs each check on the real code; the table of mutations runs it on a
mutant, named T1-1a to T1-13, and the check must fail on it. A mutant is a monkeypatch of
the named symbol, never an edit of the tree; where a check reads the vectors from a copy of the tree, the mutant edits the copy.
Rows named T1b-n are those of the follow-up order T1b (T1b-5a is the `versions` a refusal lists).
"""
from __future__ import annotations

import copy
import importlib
import inspect
import json
import re
import types

import pytest

from conftest import REPO
from protocol_helpers import VREL, WORLD, copy_tree
from sbtools import certcheck, generate, geometry, jws, payloads, pki as pkimod
from sbtools.ids import det_uuid
from sbtools.schemas import Schemas
from sbtools.verifier import DISPATCH, checkin as checkin_mod, client as client_mod, compute, held as held_mod
from sbtools.verifier import envelope as envelope_mod, lists as lists_mod, ois as ois_mod

compare_mod = importlib.import_module("sbtools.verifier.compare")  # the module: `sbtools.verifier.compare` is its function

VEC = REPO / VREL
BUILT = pkimod.build(WORLD["pki"])
BY_THUMB = {i.thumbprint: name for name, i in BUILT.identities.items()}
T = WORLD["time"]
J = lambda n: det_uuid(n)  # noqa: E731


def vec(suite: str, n: int, root=REPO) -> dict:
    return json.loads((root / VREL / "suites" / suite / f"TV-{suite.upper()}-{n:03d}.json").read_text(encoding="utf-8"))


def run(suite: str, n: int, root=REPO) -> dict:
    return compute(vec(suite, n, root), root)


def agrees(suite: str, n: int) -> list[str]:
    """The differences between the vector's expected outcome and the verifier's, through the module's `compare` as it now stands."""
    v = vec(suite, n)
    return compare_mod.compare(v["expected"], compute(v, REPO))


def resign(compact: str, edit) -> str:
    """The compact JWS again, its claims edited, signed by its own signer."""
    parsed = jws.parse(compact)
    claims = copy.deepcopy(parsed.claims)
    edit(claims)
    return jws.sign(copy.deepcopy(parsed.header), claims, BUILT.identities[BY_THUMB[parsed.header["x5t#S256"]]].key)


def edit_vector(root, suite: str, n: int, edit) -> None:
    path = root / VREL / "suites" / suite / f"TV-{suite.upper()}-{n:03d}.json"
    v = json.loads(path.read_text(encoding="utf-8"))
    edit(v)
    path.write_text(json.dumps(v, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def lenient_parse(compact: str) -> jws.Parsed:
    """What a parser that keeps the last value of a repeated member name reads: only for a test (a mutant, and the proof that
    a signature is valid over the bytes that carry the duplicate)."""
    import json as _json
    h, p, s = compact.split(".")
    raw_h, raw_p = jws.b64url_decode(h), jws.b64url_decode(p)
    return jws.Parsed(header=_json.loads(raw_h), claims=_json.loads(raw_p), signing_input=f"{h}.{p}".encode("ascii"),
                      signature=jws.b64url_decode(s), raw_header=raw_h, raw_payload=raw_p)


def crl_item(name: str) -> tuple[str, int]:
    """(the issuer's subject name, the CRL number) of a CRL of the test PKI, as `relied_on.crls` gives it."""
    crl = BUILT.crls[name]
    return crl.issuer.rfc4514_string(), crl.extensions.get_extension_for_class(pkimod.x509.CRLNumber).value.crl_number


def relied_crls(out: dict) -> set[tuple[str, int]]:
    return {(c["issuer"], c["number"]) for c in out["relied_on"]["crls"]}


# ------------------------------------------------------------------------------------------------------- mutants
def _first_level_set_not_a_set(key: str):
    def mutant(mp, tmp_path):
        mp.setattr(compare_mod, "SET_KEYS", compare_mod.SET_KEYS - {key})
        return {}

    return mutant


def _no_null_rule(mp, tmp_path):
    """T1-1b: a key of `expected` that the outcome lacks is a difference, whatever the expected value."""
    real = compare_mod.compare

    def old(expected, computed):
        return real({k: v for k, v in expected.items() if v is not None}, computed) + [
            f"{k}: expected null, computed nothing" for k, v in expected.items() if v is None and k not in computed]

    mp.setattr(compare_mod, "compare", old)
    return {}


def _nested_regions_ordered(mp, tmp_path):
    """T1-1c: the regions of a chain, and of an alert, are compared in order."""
    mp.setattr(compare_mod, "NESTED_SET_KEYS", compare_mod.NESTED_SET_KEYS - {"regions"})
    return {}


def _crls_behind_list_signers_left_out(mp, tmp_path):
    """T1-2: `relied_on.crls` holds the CRLs the checks consulted, and none behind the signer of a list `relied_on` names."""
    mp.setattr(held_mod.Held, "relied_crls", lambda self, statements, client_lists, revocation_lists: list(self.used_crls))
    return {}


def _old_aud_in_one_case(mp, tmp_path):
    """T1-3: TV-AQ-117's request names `urn:sb:test:ois-x` again, while the OIS that checked in is `urn:sb:xa:ois-x`."""
    root = copy_tree(tmp_path)
    edit_vector(root, "aq", 117, lambda v: v["input"].update(request=resign(v["input"]["request"], lambda c: c.update(aud="urn:sb:test:ois-x"))))
    return {"root": root}


def _crl_keyed_by_name_alone(mp, tmp_path):
    """T1-4: a CRL is the CRL of any CA of its issuer name, the one with the highest CRL number winning (the last one loaded is that
    one too, in the order of the contexts of the two vectors); its signature is not looked at."""
    def by_name(crls, ca):
        same = [c for c in crls if c.issuer == ca.subject]
        return max(same, key=lambda c: c.extensions.get_extension_for_class(pkimod.x509.CRLNumber).value.crl_number, default=None)

    mp.setattr(certcheck, "crl_for", by_name)
    return {}


def _json_keeps_the_last_value(mp, tmp_path):
    """T1-5: a member name twice is read with its last value, as `json.loads` does by default."""
    mp.setattr(jws, "_no_duplicates", lambda pairs: dict(pairs))
    return {}


def _band_not_tested(mp, tmp_path):
    """T1b-1: the client does not test the request's altitude band for a flight."""
    mutant = _source_mutant(client_mod.compute_client, "in_band = band is None or payloads.position_within(view, *band)", "in_band = True")
    mp.setitem(DISPATCH, ("client", "area-answer"), mutant)
    return {}


def _duplicate_dropped_not_refused(mp, tmp_path):
    """T1b-2: an object with a member name twice is read without the repeated members, its `jti` readable."""
    def dropping(pairs):
        names = [k for k, _ in pairs]
        return {k: v for k, v in pairs if names.count(k) == 1}

    mp.setattr(jws, "_no_duplicates", dropping)
    return {}


def _version_before_duplicate(mp, tmp_path):
    """T1b-3: an area query's version is judged before the object is checked for a member name twice."""
    real = ois_mod.compute_ois

    def early(vector, held):
        try:
            claims = lenient_parse(vector["input"]["body"]).claims
        except Exception:  # noqa: BLE001 - not a message at all: the real check says so
            return real(vector, held)
        if envelope_mod.version_status(claims.get("sb_ver"), held.context["supported_versions"], held.schemas) == "unsupported-version":
            return envelope_mod.refusal("unsupported-version", 400, False, gate=2, versions=held.context["supported_versions"])
        return real(vector, held)

    mp.setitem(DISPATCH, ("ois", "area-query"), early)
    return {}


def _polygon_first(mp, tmp_path):
    """T1b-4: the polygon of an authorization is tested before its unknown claims and its purpose."""
    old = '    known = held.schemas.files["messages/authorization.json"]["properties"]\n'
    mutant = _source_mutant(ois_mod.examine, old, '    if _invalid_polygon(claims):\n        return a.fail("malformed")\n' + old)
    mp.setattr(ois_mod, "examine", mutant)
    return {}


def _unsigned_error_taken_for_what_it_says(mp, tmp_path):
    """T1-6: an unsigned error is acted on by its code whatever the code."""
    mp.setattr(client_mod, "SIGNED_ONLY_CODES", ())
    return {}


def _signed_429_discarded(mp, tmp_path):
    """T1-6: a signed 429 is never accepted."""
    real = client_mod.signed_error
    mp.setattr(client_mod, "signed_error", lambda parsed, request, request_jws, held, answered_from, status=200: (
        client_mod.unreported() if status == 429 else real(parsed, request, request_jws, held, answered_from, status)))
    return {}


def _geometry_without_polygon_test(module):
    """A copy of `sbtools.geometry` whose `valid_polygon` finds nothing wrong with a polygon, in the named verifier module."""
    def mutant(mp, tmp_path):
        shim = types.SimpleNamespace(**{k: v for k, v in vars(geometry).items() if not k.startswith("__")})
        shim.valid_polygon = lambda vertices, crossing=True: None
        mp.setattr(module, "geometry", shim)
        return {}

    return mutant


def _no_alert_for_a_shape(mp, tmp_path):
    """T1-7: a boundary-map file with a shape that is not a polygon is used with no alert."""
    real = lists_mod.compute_boundary_map

    def quiet(vector, held):
        out = real(vector, held)
        if out.get("alert", {}).get("code") == "shape-invalid":
            out = {k: v for k, v in out.items() if k != "alert"}
        return out

    mp.setitem(DISPATCH, ("ois", "boundary-map"), quiet)
    mp.setitem(DISPATCH, ("client", "boundary-map"), quiet)
    return {}


def _boundary_map_schema_not_tested(mp, tmp_path):
    """T1-7: a file that matches its pin is used without a test against the boundary-map schema."""
    real = Schemas.errors
    mp.setattr(Schemas, "errors", lambda self, rel, inst: [] if rel == "lists/boundary-map.json" else real(self, rel, inst))
    return {}


def _receipt_operator_left_out(mp, tmp_path):
    """T1-9: an operator of the receipt that the fleet does not hold is left out of the answer."""
    real = ois_mod.compute_ois

    def forgetful(vector, held):
        out = real(vector, held)
        known = {o["id"] for o in held.fleet["operators"]}
        if out.get("outcome") == "accepted":
            out = {**out, "operators": [o for o in out["operators"] if o["id"] in known]}
        return out

    mp.setitem(DISPATCH, ("ois", "area-query"), forgetful)
    return {}


def _no_identification_in_the_fleet(mp, tmp_path):
    """T1-10: the fleet file writes no `identification`."""
    real = payloads.fleet_flight
    mp.setattr(payloads, "fleet_flight", lambda f: {k: v for k, v in real(f).items() if k != "identification"})
    return {}


def _source_mutant(func, old: str, new: str):
    """`func` compiled again, in its own module's namespace, with `old` replaced by `new` once in its source."""
    source = inspect.getsource(func)
    assert source.count(old) == 1, f"{old!r} is not exactly once in {func.__name__}"
    namespace = dict(vars(inspect.getmodule(func)))
    exec(compile(source.replace(old, new), inspect.getsourcefile(func), "exec"), namespace)
    return namespace[func.__name__]


def _check_out_lease_not_tested(mp, tmp_path):
    """T1-12: the lease end of a check-out's receipt is not compared with its `iat`."""
    mutant = _source_mutant(checkin_mod.compute_ois_receipt, 'if claims["lease_until"] != want_lease or recorded != named:',
                            'if (claims["lease_until"] != want_lease and sent.get("check_out") is not True) or recorded != named:')
    mp.setitem(DISPATCH, ("ois", "receipt"), mutant)
    return {}


def _check_out_operators_not_tested(mp, tmp_path):
    """T1-12: the operators of a check-out's receipt are not compared with the (empty) list a check-out names."""
    mutant = _source_mutant(checkin_mod.compute_ois_receipt, 'if claims["lease_until"] != want_lease or recorded != named:',
                            'if claims["lease_until"] != want_lease or (recorded != named and sent.get("check_out") is not True):')
    mp.setitem(DISPATCH, ("ois", "receipt"), mutant)
    return {}


def _report_owed_for_a_discarded_signed_error(mp, tmp_path):
    """T1-12: a signed error that fails its checks is reported `malformed`."""
    def owing(real):
        def wrapped(vector, held):
            out = real(vector, held)
            if out == {"outcome": "discarded"}:
                out = {"outcome": "discarded", "fault_report": "malformed"}
            return out

        return wrapped

    for key in (("ois", "receipt"), ("client", "area-answer"), ("client", "id-answer")):
        mp.setitem(DISPATCH, key, owing(DISPATCH[key]))
    return {}


def _operators_of_a_receipt_of_the_check_in_left_on_a_client_vector(mp, tmp_path):
    """T1-13: TV-AQ-023 is built on the OIS's context again: it holds the OIS's own ID, its fleet and its receipts."""
    root = copy_tree(tmp_path)
    edit_vector(root, "aq", 23, lambda v: v["context"].update(ois="urn:sb:test:ois-x", fleet="fixtures/fleets/base.json",
                                                              receipts={"urn:sb:test:client-v": ["urn:sb:test:operator-a"]}))
    return {"root": root}


def _manifest_prefers_a_version_not_supported(mp, tmp_path):
    """T1-13: TV-CI-072's client supports core 0.0 only, while its manifest prefers core 1.0."""
    root = copy_tree(tmp_path)
    edit_vector(root, "ci", 72, lambda v: v["context"].update(supported_versions=[{"core": "0.0"}]))
    return {"root": root}


# ----------------------------------------------------------------------------------------------------- the checks
A, B = {"client": "a", "addresses": ["u", "v"], "operators": ["x", "y"]}, {"client": "b", "addresses": ["w"], "operators": ["z"]}

FIRST_LEVEL_SETS = ("flights", "accepted", "cooperative_zones", "anomalies", "check_ins", "check_outs", "allowed_by", "unauthorized",
                    "fault_reports", "rejected", "chains", "level_not_met", "stale_view", "dropped", "authorizations_rejected", "operators",
                    "versions")


def check_first_level_lists_no_requirement_orders_are_sets(**_):
    """README, "Comparing an outcome" (T1-1a): flights, accepted, cooperative_zones, anomalies, check_ins, check_outs, allowed_by,
    unauthorized, fault_reports, rejected, chains, level_not_met, stale_view, dropped, authorizations_rejected, operators and the
    `versions` a refusal lists (T1b-5a) are sets, each compared whatever its order; a missing or an extra member is a difference;
    the lists a requirement orders (`items`, `results`) are not, and `warnings` counts a warning as many times as it appears."""
    for key in FIRST_LEVEL_SETS:
        assert compare_mod.compare({key: [A, B]}, {key: [B, A]}) == [], key
        assert compare_mod.compare({key: [A, B]}, {key: [A]}) != [], key
        assert compare_mod.compare({key: [A]}, {key: [A, B]}) != [], key
    two_rejected = [{"index": 0, "reason": "malformed"}, {"index": 1, "reason": "no-valid-parent"}]
    assert compare_mod.compare({"rejected": two_rejected}, {"rejected": list(reversed(two_rejected))}) == []
    for key in ("items", "results"):
        assert compare_mod.compare({key: [A, B]}, {key: [B, A]}) != [], key
    assert compare_mod.compare({"warnings": [A, A, B]}, {"warnings": [B, A, A]}) == []
    assert compare_mod.compare({"warnings": [A, A]}, {"warnings": [A]}) != []


def check_a_null_equals_an_absent_key(**_):
    """README, "Comparing an outcome" (T1-1b): an expected `null` is met by an absent key, and by a key the outcome holds as null;
    it is not met by a value. A key of `expected` that is not null and is absent is a difference."""
    assert compare_mod.compare({"fault_report": None}, {}) == []
    assert compare_mod.compare({"fault_report": None, "outcome": "x"}, {"outcome": "x"}) == []
    assert compare_mod.compare({"fault_report": None}, {"fault_report": None}) == []
    assert compare_mod.compare({"fault_report": None}, {"fault_report": "malformed"}) != []
    assert compare_mod.compare({"fault_report": "malformed"}, {}) != []
    assert compare_mod.compare({"status": 200}, {"status": 200, "extra": 1}) == []


def check_the_nested_lists_that_are_sets_are_sets_wherever_they_appear(**_):
    """README, "Comparing an outcome" (T1-1c): the `regions` and `capped` of a chain, the `addresses` and `operators` of a check-in
    owed, the `operators` of a receipt, the `endpoints` of a fault report and the `regions` of an alert are sets; the
    `authorizations` of a chain, the `credentials` of a result and `versions` are compared in order."""
    chain = {"authorizations": ["j1", "j2"], "regions": ["XAAA", "XAAB"], "capped": ["XAAC", "XAAD"], "boundary_map": "bm-1"}
    swapped = {**chain, "regions": ["XAAB", "XAAA"], "capped": ["XAAD", "XAAC"]}
    assert compare_mod.compare({"chains": [chain]}, {"chains": [swapped]}) == []
    assert compare_mod.compare({"chains": [chain]}, {"chains": [{**chain, "regions": ["XAAA"]}]}) != []
    assert compare_mod.compare({"chains": [chain]}, {"chains": [{**chain, "authorizations": ["j2", "j1"]}]}) != []
    owed = {"client": "c", "addresses": ["a1", "a2"], "operators": ["o1", "o2"], "compliance": False}
    assert compare_mod.compare({"check_ins": [owed]}, {"check_ins": [{**owed, "addresses": ["a2", "a1"], "operators": ["o2", "o1"]}]}) == []
    receipt = {"lease_until": 1, "operators": ["o1", "o2"], "operator_entries": [{"id": "o1"}, {"id": "o2"}],
               "versions": [{"core": "0.0"}, {"core": "1.0"}]}
    assert compare_mod.compare({"receipt": receipt}, {"receipt": {**receipt, "operators": ["o2", "o1"]}}) == []
    assert compare_mod.compare({"receipt": receipt}, {"receipt": {**receipt, "operator_entries": list(reversed(receipt["operator_entries"]))}}) == []
    assert compare_mod.compare({"receipt": receipt}, {"receipt": {**receipt, "versions": list(reversed(receipt["versions"]))}}) != []
    report = {"code": "endpoints-changed", "to": "t", "endpoints": ["e1", "e2"]}
    assert compare_mod.compare({"fault_reports": [report]}, {"fault_reports": [{**report, "endpoints": ["e2", "e1"]}]}) == []
    alert = {"code": "shape-invalid", "version": "bm-9", "regions": ["XAAA", "XAAB"]}
    assert compare_mod.compare({"alert": alert}, {"alert": {**alert, "regions": ["XAAB", "XAAA"]}}) == []
    assert compare_mod.compare({"alert": alert}, {"alert": {**alert, "regions": ["XAAA"]}}) != []
    result = {"id": "i", "status": "identified", "credentials": ["j1", "j2"], "by": "position"}
    assert compare_mod.compare({"results": [result]}, {"results": [{**result, "credentials": ["j2", "j1"]}]}) != []
    # A nested object has exactly the expected keys.
    assert compare_mod.compare({"alert": alert}, {"alert": {**alert, "extra": 1}}) != []


def check_relied_on_names_the_crls_behind_every_signer(**_):
    """SB-0682, SB-0907 (T1-2; TV-AQ-090, TV-PKI-016, TV-ERR-023, TV-ERR-024, TV-ERR-025): `relied_on.crls` holds the CRL of every
    CA on a certificate path the receiver checked: the request's signer (Client V, under State A's CA), an authorization's
    signer (Authority A, under State A's CA) and the signer of each list `relied_on` names, besides the root's. TV-AQ-090 names
    State B's client list, signed under State B's CA, so State B's CRL (7) is among them; the check-in refusals name State A's
    lists, signed under State A's CA, and OIS X is under the trial CA."""
    root, a118, a117, b7, trial = (crl_item(n) for n in ("root-ca", "state-a-ca", "state-a-ca-117", "state-b-ca", "trial-ca"))
    assert relied_crls(run("aq", 90)) == {root, a118, b7}
    assert relied_crls(run("pki", 16)) == {root, a117, b7}
    for n in (23, 24, 25):
        assert relied_crls(run("err", n)) == {root, a118, trial}, n


EXCEPTIONS: dict[str, str] = {}  # no answer vector of the suites has a request or a signer wrong on purpose: no vector is excused


def check_a_request_names_the_ois_asked(root=REPO, **_):
    """SB-0602 (T1-3): the request of every vector of kind area-answer and id-answer names, as `aud`, the OIS that checked in (the
    context's `check_in.ois`), as a request the client sent to it does; except the vectors of EXCEPTIONS, each with its reason."""
    manifest = json.loads((root / VREL / "manifest.json").read_text(encoding="utf-8"))
    wrong = []
    for entry in manifest["vectors"]:
        if entry["kind"] not in ("area-answer", "id-answer") or entry["id"] in EXCEPTIONS:
            continue
        v = json.loads((root / VREL / entry["file"]).read_text(encoding="utf-8"))
        if jws.parse(v["input"]["request"]).claims["aud"] != v["context"]["check_in"]["ois"]:
            wrong.append(entry["id"])
    assert wrong == []
    for n in (117, 133):
        assert jws.parse(vec("aq", n, root)["input"]["request"]).claims["aud"] == "urn:sb:xa:ois-x"
    assert jws.parse(vec("id", 55, root)["input"]["request"]).claims["aud"] == "urn:sb:xa:ois-x"


def _crl_pair(a: str, b: str) -> list:
    return [BUILT.crls[a], BUILT.crls[b]]


def check_a_crl_is_its_cas_by_name_and_key(**_):
    """SB-0262, SB-0243, SB-0690 (T1-4; TV-PKI-038, TV-PKI-039): of two CRLs of one issuer name, State XA's CA's is the one whose
    signature verifies with its key, whatever the CRL numbers; the CRL of the other CA never stands in for it. TV-PKI-038: XA's
    CRL (number 2) lists OIS X's certificate (serial 611) and XB's, with number 3, lists nothing: the answer is discarded,
    signature-invalid. TV-PKI-039: XA's CRL (number 4) lists nothing and XB's (number 5) lists 611: the answer is accepted."""
    xa, xb = BUILT.identities["mock-xa-ca"].cert, BUILT.identities["mock-xb-ca"].cert
    assert xa.subject == xb.subject
    for first, second, picked_xa, picked_xb in (("mock-xa-ca-2", "mock-xb-ca-3", 2, 3), ("mock-xa-ca-4", "mock-xb-ca-5", 4, 5)):
        crls = _crl_pair(first, second)
        number = lambda c: c.extensions.get_extension_for_class(pkimod.x509.CRLNumber).value.crl_number  # noqa: E731
        assert number(certcheck.crl_for(crls, xa)) == picked_xa and number(certcheck.crl_for(list(reversed(crls)), xa)) == picked_xa
        assert number(certcheck.crl_for(crls, xb)) == picked_xb and number(certcheck.crl_for(list(reversed(crls)), xb)) == picked_xb
        assert certcheck.crl_for([BUILT.crls[second]], xa) is None, "the CRL of the other CA is not this CA's"
        assert certcheck.crl_for([], xa) is None
    assert run("pki", 38) == {"outcome": "discarded", "fault_report": "signature-invalid"}
    assert run("pki", 39) == {"outcome": "accepted", "anomalies": []}
    for n in (38, 39):  # the client holds both namesake CRLs, both mock roots, and the answer is signed by OIS X under XA
        v = vec("pki", n)
        names = {BUILT.crls[x].issuer for x in ("mock-xa-ca", "mock-xb-ca")}
        held = held_mod.load(v, REPO)
        assert sum(1 for c in held.crls if c.issuer in names) == 2


def check_a_member_name_twice_is_malformed(**_):
    """SB-5102, SB-0628, SB-0341, SB-5615, SB-0535 (T1-5; TV-ENV-029 to TV-ENV-034): a header or claims in which one JSON object holds
    a member name twice, at any depth, is not accepted: a request is 400 malformed, unsigned, at gate 2 (aud twice, alg twice, a
    member of `query` twice); an authorization is rejected as malformed (the request: 403 credential-invalid, signed, gate 7, though
    its other value would make a valid chain); an answer is discarded; a new copy of a
    list is not taken, reason form, the copy held kept. The signature of each is valid over the bytes that carry the duplicate."""
    for n in (29, 30, 31):
        out = run("env", n)
        assert (out["outcome"], out["status"], out["code"], out["signed"], out["gate"]) == ("refused", 400, "malformed", False, 2), n
    out = run("env", 32)
    assert (out["outcome"], out["status"], out["code"], out["signed"], out["gate"]) == ("refused", 403, "credential-invalid", True, 7)
    assert run("env", 33).get("outcome") == "discarded"
    out = run("env", 34)
    assert (out["outcome"], out["reason"], out["held"]["seq"]) == ("kept", "form", 12)
    # The signatures are valid over those bytes: read by a parser that keeps the last value, the request of TV-ENV-029 verifies
    # with its signer's key, so only SB-5102 refuses it.
    body = vec("env", 29)["input"]["body"]
    with pytest.raises(jws.JwsError):
        jws.parse(body)
    lenient = lenient_parse(body)
    assert jws.verify(lenient, BUILT.identities["client-v"].cert.public_key())
    assert re.search(rb'"aud":"urn:sb:test:ois-x","aud":"urn:sb:test:ois-y"', lenient.raw_payload), "its own value first, then the other"
    # The rule holds at any depth, in a list too, and a member named once is read as before.
    deep = jws.b64url(b'{"a":{"b":[{"c":1,"c":2}]}}')
    with pytest.raises(jws.JwsError):
        jws.parse(f"{jws.b64url(b'{}')}.{deep}.{jws.b64url(b'x')}")
    ok = jws.b64url(b'{"a":{"b":[{"c":1,"d":2}]}}')
    assert jws.parse(f"{jws.b64url(b'{}')}.{ok}.{jws.b64url(b'x')}").claims == {"a": {"b": [{"c": 1, "d": 2}]}}
    assert jws.json_bytes_with_duplicate({"x": {"y": 1, "z": 2}}, "x.y", 9) == b'{"x":{"y":1,"y":9,"z":2}}'


def check_nothing_is_read_from_an_object_with_a_member_twice(**_):
    """SB-5102, SB-0697 (T1b-2; TV-ENV-033, TV-ENV-032): an answer whose claims repeat `iss` is discarded and owes no fault
    report, for its `jti`, which appears once, is not read either: nothing is read from the object (`"fault_report": null`). The
    delegation of TV-ENV-032, whose `sub` is repeated, is named in `rejected` by its index and the sub-reason malformed, with no
    `jti`; the credential beside it, valid and in no chain that ends at the client, is `wrong-subject`, named by its `jti`."""
    out = run("env", 33)
    assert out["outcome"] == "discarded" and out.get("fault_report") is None
    assert vec("env", 33)["expected"]["fault_report"] is None
    c1 = jws.parse(jws.parse(vec("env", 32)["input"]["body"]).claims["authorizations"][0]).claims["jti"]
    assert run("env", 32)["rejected"] == [{"index": 0, "jti": c1, "reason": "wrong-subject"}, {"index": 1, "reason": "malformed"}]
    assert agrees("env", 32) == [] and agrees("env", 33) == []


def check_a_member_name_twice_is_refused_before_the_version(**_):
    """SB-5102, SB-0622 (T1b-3; TV-ENV-035): a request whose claims repeat `aud` and whose `sb_ver` names core 1.0, a major OIS X
    does not support, is 400 malformed at gate 2, unsigned, not the unsupported-version of the version check: the duplicate is
    refused as the object is read, before any other check of its content."""
    out = run("env", 35)
    assert (out["outcome"], out["status"], out["code"], out["signed"], out["gate"]) == ("refused", 400, "malformed", False, 2)
    claims = lenient_parse(vec("env", 35)["input"]["body"]).claims
    assert claims["sb_ver"] == {"core": "1.0"}


def check_a_polygon_is_judged_among_the_rest_of_the_claims(**_):
    """SB-0341, SB-0340, SB-0342 (T1b-4; TV-AUTH-034): the checks of an authorization run in the order of SB-0340, the unknown
    claims and the purpose before the rest of its claims, a polygon with crossing edges among them: a credential with an unknown
    claim and a polygon with crossing edges is rejected `unknown-claim`, naming the claim, and not `malformed`."""
    out = run("auth", 34)
    assert (out["outcome"], out["status"], out["code"], out["gate"]) == ("refused", 403, "credential-invalid", 7)
    assert [(r["reason"], r.get("claim")) for r in out["rejected"]] == [("unknown-claim", "zone")]
    claims = jws.parse(jws.parse(vec("auth", 34)["input"]["body"]).claims["authorizations"][0]).claims
    assert geometry.valid_polygon(payloads.read_polygon(claims["airspace"]["polygons"][0])) == "crossing-edges"


def check_a_flight_passes_the_request_band_by_either_altitude(**_):
    """SB-0694, SB-0612 (T1b-1; TV-AQ-159, TV-AQ-179, TV-AQ-180): a flight that has both its altitudes outside the request's band is
    dropped as an anomaly, reason area, and reported content-invalid; one altitude inside is enough, the numbers as they stand.
    F1 flies at 18,000 m geometric and 17,850 m barometric: against 18,500 to 19,500 m both lie below, against 17,900 to
    18,100 m the geometric one lies inside. TV-AQ-159's band, 23,000 to 25,000 m, leaves F1 out beside the area it already drops."""
    f1 = det_uuid("flight:F1")
    assert run("aq", 179) == {"outcome": "accepted", "anomalies": [{"flight": f1, "reason": "area"}], "fault_report": "content-invalid"}
    assert run("aq", 180) == {"outcome": "accepted", "anomalies": []}
    out = run("aq", 159)
    assert {"flight": f1, "reason": "area"} in out["anomalies"] and len(out["anomalies"]) == 2
    assert agrees("aq", 159) == []


def _signed_only_codes_of_section_9() -> set[str]:
    text = (REPO / "spec" / "09-errors.md").read_text(encoding="utf-8")
    rows = re.findall(r"^\| `([a-z-]+)` \| (\d{3}) \| ([^|]+) \|", text, re.M)
    return {code for code, _status, signed in rows if signed.strip().startswith("Yes")}


def check_an_error_is_what_it_claims_to_be(**_):
    """SB-0917 (T1-6; TV-AQ-175, TV-AQ-176): an error that comes unsigned with a code V0 sends only signed (the codes of section 9's
    table marked `Yes` in its Signed column) is discarded; one that comes signed with a 429 or a 503, bound to the request and
    signed by the OIS that checked in, is accepted, with its class Wait."""
    assert _signed_only_codes_of_section_9() == {"too-complex", "credential-invalid", "scope-not-granted", "area-outside-scope",
                                                 "ois-not-authorized", "ois-blocked"}
    assert set(client_mod.SIGNED_ONLY_CODES) == _signed_only_codes_of_section_9()
    assert run("aq", 175) == {"outcome": "discarded"}
    assert run("aq", 176) == {"outcome": "accepted", "code": "rate-limited", "class": "wait"}
    # An unsigned 429 and 503 are still accepted as Wait: only the codes V0 sends signed are discarded.
    held = held_mod.load(vec("aq", 175), REPO)
    for code, status in (("rate-limited", 429), ("unavailable", 503)):
        body = json.dumps({"type": "urn:sb:problem:" + code, "status": status, "title": "A refusal"})
        assert client_mod.unsigned_error(held, {"status": status, "body": body}) == {"outcome": "accepted", "code": code, "class": "wait"}


SQUARE = [(0.0, 0.0), (0.0, 2.0), (2.0, 2.0), (2.0, 0.0)]
BOWTIE = [(0.0, 0.0), (2.0, 2.0), (0.0, 2.0), (2.0, 0.0)]


def check_a_polygon_is_valid_only_without_crossing_edges_a_repeated_vertex_or_a_closed_ring(**_):
    """SB-0662 (T1-7), the rule the checks below apply: no crossing edges, no repeated vertex, a last vertex different from the
    first."""
    assert geometry.valid_polygon(SQUARE) is None
    assert geometry.valid_polygon(BOWTIE) == "crossing-edges"
    assert geometry.valid_polygon([(0.0, 0.0), (0.0, 2.0), (0.0, 2.0), (2.0, 2.0), (2.0, 0.0)]) == "repeated-vertex"
    assert geometry.valid_polygon([*SQUARE, SQUARE[0]]) == "closed"


def check_an_authorization_with_a_polygon_that_is_not_one_is_malformed(**_):
    """SB-0341, SB-0662, SB-0653 (T1-7; TV-AUTH-032, TV-AUTH-033): a credential that grants a polygon with crossing edges, or with a
    repeated vertex, is rejected as malformed, and with no other valid chain the request is a signed 403 credential-invalid at
    gate 7; the entry names the credential by its `jti`, which can be read."""
    for n, name in ((32, "A-bowtie"), (33, "A-repeated-vertex")):
        v = vec("auth", n)
        poly = jws.parse(v["input"]["body"]).claims["authorizations"][0]
        assert len(jws.parse(poly).claims["airspace"]["polygons"]) == 1
        out = run("auth", n)
        assert (out["outcome"], out["status"], out["code"], out["signed"], out["gate"]) == ("refused", 403, "credential-invalid", True, 7)
        assert out["rejected"] == [{"index": 0, "jti": jws.parse(poly).claims["jti"], "reason": "malformed"}], name
        assert agrees("auth", n) == []


def check_a_cooperative_zone_with_crossing_edges_is_an_anomaly(**_):
    """SB-0695, SB-0662, SB-0697 (T1-7; TV-AQ-177): an answer returning a cooperative zone whose outline has crossing edges, and which
    is otherwise valid and inside the area applied, is accepted with that area dropped as an anomaly, reason payload, and a
    fault report content-invalid."""
    v = vec("aq", 177)
    outline = jws.parse(v["input"]["response"]["body"]).claims["cooperative_zones"][0]["zone"]["volume"]["outline_polygon"]
    assert geometry.valid_polygon(payloads.read_polygon(outline)) == "crossing-edges"
    assert not Schemas(REPO).errors("payloads/cooperative-zone.json", jws.parse(v["input"]["response"]["body"]).claims["cooperative_zones"][0]["zone"])
    assert run("aq", 177) == {"outcome": "accepted", "anomalies": [{"zone": det_uuid("area:CP1"), "reason": "payload"}],
                              "fault_report": "content-invalid"}


def check_a_boundary_map_with_a_shape_that_is_not_a_polygon_raises_an_alert(**_):
    """SB-5506, SB-0526 (T1-7; TV-LIST-055): a file whose hash is configured and pinned, and that is valid against the schema,
    but holds a shape with crossing edges, is used, and the receiver alerts its team: shape-invalid, with the version and the
    region (XAAA; XAAB is a square)."""
    out = run("list", 55)
    assert out["outcome"] == "used" and out["held"]["version"] == "bm-9"
    assert out.get("alert") == {"code": "shape-invalid", "version": "bm-9", "regions": ["XAAA"]}
    assert agrees("list", 55) == []


def check_a_boundary_map_that_fails_the_schema_is_not_used(**_):
    """SB-0526 (T1-7; TV-LIST-056): a file whose hash is configured and pinned, and that fails the boundary-map schema (a region
    with no state), is not used and nothing is held, reason schema, and the receiver alerts its team: not-a-boundary-map, with the
    version. A file of the world that is valid raises no alert."""
    out = run("list", 56)
    assert (out["outcome"], out.get("reason"), out.get("held")) == ("absent", "schema", None)
    assert out.get("alert") == {"code": "not-a-boundary-map", "version": "bm-8"}
    assert agrees("list", 56) == []
    assert "alert" not in run("list", 34)


def check_an_operator_the_ois_no_longer_answers_for_is_not_complete_since_the_receipt(**_):
    """SB-5600 (T1-9; TV-AQ-178; README, `receipt_times`): the receipt names Operators A, B and C; the fleet holds A (complete) and B
    (not complete since 1793627280), not C: the answer holds the three operators, C not complete `since` the receipt's `iat`. Every
    area query whose context holds receipts also holds their times, one fixed time 3,600 s before the world's time."""
    out = run("aq", 178)
    assert out["operators"] == [{"id": "urn:sb:test:operator-a", "complete": True},
                                {"id": "urn:sb:test:operator-b", "complete": False, "since": 1793627280},
                                {"id": "urn:sb:test:operator-c", "complete": False, "since": T - 3600}]
    manifest = json.loads((VEC / "manifest.json").read_text(encoding="utf-8"))
    for entry in manifest["vectors"]:
        if entry["kind"] != "area-query":
            continue
        ctx = json.loads((VEC / entry["file"]).read_text(encoding="utf-8"))["context"]
        if "receipts" in ctx:
            assert ctx["receipt_times"] == {client: T - 3600 for client in ctx["receipts"]}, entry["id"]


def _fleet_with_switches() -> dict:
    fleet = copy.deepcopy(WORLD["fleets"]["base"])
    common = dict(operator="urn:sb:test:operator-a", lat=1.0, lng=1.0, alt=18000, pressure_altitude=17850, measured=T - 100,
                  freshness_s=60, extrapolated=False)
    fleet["flights"] += [{"name": "S1", "position": False, **common}, {"name": "S2", "aircraft": False, **common},
                         {"name": "S3", "identification": False, **common}, {"name": "S4", "operator": "urn:sb:test:operator-b",
                          **{k: v for k, v in common.items() if k != "operator"}}]
    return fleet


def check_the_fleet_file_holds_an_identification_for_every_flight(**_):
    """README, "A fleet file holds ..." (T1-10): every flight entry has its `flight_id` and `operator_id` at its own level and an
    `identification` valid against the Identification schema, with an operator part and an aircraft part holding a
    registration; a flight the world says the OIS holds no position for (`"position": false`) has no `position`, one with
    `"aircraft": false` an identification with the operator part alone, one with `"identification": false` none."""
    schemas = Schemas(REPO)
    fleet = _fleet_with_switches()
    file = generate.fleet_file(fleet)
    by_name = {f["name"]: f for f in file["flights"]}
    assert len(by_name) == len(fleet["flights"])
    for world in fleet["flights"]:
        entry = by_name[world["name"]]
        assert entry["flight_id"] == det_uuid("flight:" + world["name"]) and entry["operator_id"] == world["operator"]
        if world.get("identification", True) is False:
            assert "identification" not in entry
            continue
        assert "identification" in entry, world["name"]
        assert not schemas.errors("payloads/identification.json", entry["identification"]), world["name"]
        assert entry["identification"]["operator"]["operator_id"] == world["operator"]
        assert ("aircraft" in entry["identification"]) is (world.get("aircraft", True) is not False), world["name"]
        if "aircraft" in entry["identification"]:
            assert entry["identification"]["aircraft"]["registration"]
    assert "position" not in by_name["S1"] and all("position" in by_name[n] for n in ("F1", "S2", "S3", "S4"))
    assert payloads.read_fleet_flight(by_name["S1"]) is None
    view = payloads.read_fleet_flight(by_name["S4"])
    assert (view.flight_id, view.operator_id) == (det_uuid("flight:S4"), "urn:sb:test:operator-b")
    # The files of the repository: the same, for every flight of the world's fleets.
    for path in sorted((VEC / "fixtures" / "fleets").glob("*.json")):
        for entry in json.loads(path.read_text(encoding="utf-8"))["flights"]:
            assert not schemas.errors("payloads/identification.json", entry["identification"]), (path.name, entry["name"])
    # The verifier gives an identified result the aircraft its fleet's Identification holds.
    v = vec("id", 1)
    held = held_mod.load(v, REPO)
    f1 = next(f for f in held.fleet["flights"] if f["flight_id"] == det_uuid("flight:F1"))
    from sbtools.verifier import identification as identification_mod
    assert identification_mod.compute_ois_id(v, held)["results"][0]["aircraft"] is True
    del f1["identification"]["aircraft"]
    result = identification_mod.compute_ois_id(v, held)["results"][0]
    assert result["status"] == "identified" and result["aircraft"] is False and "aircraft" not in result["identification"]


def check_the_basis_of_a_set_does_not_call_it_sorted(**_):
    """A-08 (T1-11): no requirement orders the endpoints of a report or the addresses of a check-in owed, and decision 0001 has no
    such rule: the basis of TV-CI-075, TV-CI-090 and TV-CI-116 does not say the list is sorted, or cite the decision."""
    cases = json.loads((VEC / "suites" / "ci" / "cases.json").read_text(encoding="utf-8"))["cases"]
    for case in cases:
        if case["id"] in ("TV-CI-075", "TV-CI-090", "TV-CI-116"):
            assert "sorted" not in case["basis"] and "decision 0001" not in case["basis"], case["id"]


def check_a_check_out_receipt_is_judged_on_its_lease_and_on_its_operators(**_):
    """SB-0564 (T1-12; TV-CI-126, TV-CI-135): the receipt of a check-out gives its own `iat` as its lease end and names no operators;
    each of the two is discarded as content-invalid, address as SB-0567, when it fails the one: TV-CI-126's receipt names no
    operators and gives a 24 h lease; TV-CI-135's gives its `iat` and names the check-in's operators."""
    lease = jws.parse(vec("ci", 126)["input"]["response"]["body"]).claims
    assert "operators" not in lease and lease["lease_until"] != lease["iat"]
    operators = jws.parse(vec("ci", 135)["input"]["response"]["body"]).claims
    assert operators["lease_until"] == operators["iat"] and operators["operators"]
    for n in (126, 135):
        assert run("ci", n) == {"outcome": "discarded", "fault_report": {
            "code": "content-invalid", "to": "https://client-v.example.test/statebridge/v0/fault-reports"}}, n
        assert agrees("ci", n) == []


def check_only_the_operator_fails_in_the_answer_of_an_operator_not_of_the_receipt(**_):
    """SB-0693 (T1-12; TV-AQ-099): the flight of an operator the receipt does not record lies inside the request item and the area
    applied, so its operator is the one check it fails: with the operator in the receipt, the flight and the area are no anomaly."""
    v = vec("aq", 99)
    assert run("aq", 99)["anomalies"] and agrees("aq", 99) == []
    v["context"]["check_in"]["operators"] = ["urn:sb:test:operator-a", "urn:sb:test:operator-b"]
    assert compute(v, REPO) == {"outcome": "accepted", "anomalies": []}


NO_REPORT = [("ci", 112), *[("aq", n) for n in (108, 109, 123, 124, 125, 126, 127, 145)], ("id", 54)]


def check_no_fault_report_is_owed_where_a_vector_says_so(**_):
    """SB-0567, SB-0938, SB-0933, SB-5620 (T1-12; TV-CI-112, TV-AQ-108, 109, 123 to 127, 145, TV-ID-054): a signed error that fails
    its checks, an answer whose `jti` cannot be read, and an anomaly a newer list explains owe no fault report: each vector states
    `"fault_report": null`, and the outcome has none."""
    for suite, n in NO_REPORT:
        assert "fault_report" in vec(suite, n)["expected"] and vec(suite, n)["expected"]["fault_report"] is None, (suite, n)
        assert agrees(suite, n) == [], (suite, n)
        assert compute(vec(suite, n), REPO).get("fault_report") is None, (suite, n)


MANIFEST_VECTORS = [("ci", 72), ("ci", 73), ("ci", 101), ("ci", 102), ("ver", 18), ("ver", 19)]


def check_the_contexts_of_the_client_vectors(root=REPO, **_):
    """A-10, A-19 (T1-13): the six vectors whose client prefers core 1.0 in its manifest hold `supported_versions` that include core
    1.0; TV-AQ-023, 024, 027 and 028 are built on the client's context; no client-role vector holds `ois`, `fleet` or `receipts`;
    no answer vector holds the address or the rate of an HTTP input."""
    for suite, n in MANIFEST_VECTORS:
        ctx = vec(suite, n, root)["context"]
        preferred = next(m for m in ctx["manifest"] if m["status"] == "preferred")
        assert preferred["core"] in {s["core"] for s in ctx["supported_versions"]}, (suite, n)
    manifest = json.loads((root / VREL / "manifest.json").read_text(encoding="utf-8"))
    for entry in manifest["vectors"]:
        if entry["role"] != "client":
            continue
        ctx = json.loads((root / VREL / entry["file"]).read_text(encoding="utf-8"))["context"]
        assert not {"ois", "fleet", "receipts"} & set(ctx), entry["id"]
        if entry["kind"] in ("area-answer", "id-answer"):
            assert not {"last_accepted", "remote_address", "address_over_limit", "receipt_times"} & set(ctx), entry["id"]
    for n in (23, 24, 27, 28):
        assert "client" in vec("aq", n, root)["context"] and "check_in" in vec("aq", n, root)["context"]


CHECKS = [check_nothing_is_read_from_an_object_with_a_member_twice, check_a_member_name_twice_is_refused_before_the_version,
          check_a_polygon_is_judged_among_the_rest_of_the_claims, check_a_flight_passes_the_request_band_by_either_altitude,
          check_first_level_lists_no_requirement_orders_are_sets, check_a_null_equals_an_absent_key,
          check_the_nested_lists_that_are_sets_are_sets_wherever_they_appear, check_relied_on_names_the_crls_behind_every_signer,
          check_a_request_names_the_ois_asked, check_a_crl_is_its_cas_by_name_and_key, check_a_member_name_twice_is_malformed,
          check_an_error_is_what_it_claims_to_be,
          check_a_polygon_is_valid_only_without_crossing_edges_a_repeated_vertex_or_a_closed_ring,
          check_an_authorization_with_a_polygon_that_is_not_one_is_malformed,
          check_a_cooperative_zone_with_crossing_edges_is_an_anomaly,
          check_a_boundary_map_with_a_shape_that_is_not_a_polygon_raises_an_alert,
          check_a_boundary_map_that_fails_the_schema_is_not_used,
          check_an_operator_the_ois_no_longer_answers_for_is_not_complete_since_the_receipt,
          check_the_fleet_file_holds_an_identification_for_every_flight, check_the_basis_of_a_set_does_not_call_it_sorted,
          check_a_check_out_receipt_is_judged_on_its_lease_and_on_its_operators,
          check_only_the_operator_fails_in_the_answer_of_an_operator_not_of_the_receipt,
          check_no_fault_report_is_owed_where_a_vector_says_so, check_the_contexts_of_the_client_vectors]


@pytest.mark.parametrize("check", CHECKS, ids=lambda c: c.__name__)
def test_the_check_holds_on_the_real_verifier(check):
    check()


# ----------------------------------------------------------------------------------------------------- mutations
MUTATIONS = {
    "T1-1a: `rejected` compared in order": (check_first_level_lists_no_requirement_orders_are_sets, _first_level_set_not_a_set("rejected")),
    "T1-1b: an expected null is not an absent key": (check_a_null_equals_an_absent_key, _no_null_rule),
    "T1-1c: the regions of a chain compared in order": (check_the_nested_lists_that_are_sets_are_sets_wherever_they_appear,
                                                       _nested_regions_ordered),
    "T1-2: no CRL behind a list signer": (check_relied_on_names_the_crls_behind_every_signer, _crls_behind_list_signers_left_out),
    "T1-3: the old aud in one case": (check_a_request_names_the_ois_asked, _old_aud_in_one_case),
    "T1-4: CRLs keyed by name alone, the highest number winning": (check_a_crl_is_its_cas_by_name_and_key, _crl_keyed_by_name_alone),
    "T1b-1: the band skipped at the client": (check_a_flight_passes_the_request_band_by_either_altitude, _band_not_tested),
    "T1b-2: the jti of an object with a member twice is named": (check_nothing_is_read_from_an_object_with_a_member_twice,
                                                                 _duplicate_dropped_not_refused),
    "T1b-3: the version tested before the duplicate": (check_a_member_name_twice_is_refused_before_the_version, _version_before_duplicate),
    "T1b-4: the polygon tested first": (check_a_polygon_is_judged_among_the_rest_of_the_claims, _polygon_first),
    "T1b-5a: the versions a refusal lists compared in order": (check_first_level_lists_no_requirement_orders_are_sets,
                                                               _first_level_set_not_a_set("versions")),
    "T1-5: the JSON parser keeps the last value": (check_a_member_name_twice_is_malformed, _json_keeps_the_last_value),
    "T1-6: an unsigned error taken for what it says": (check_an_error_is_what_it_claims_to_be, _unsigned_error_taken_for_what_it_says),
    "T1-6: a signed 429 discarded": (check_an_error_is_what_it_claims_to_be, _signed_429_discarded),
    "T1-7: no polygon test of an authorization": (check_an_authorization_with_a_polygon_that_is_not_one_is_malformed,
                                                 _geometry_without_polygon_test(ois_mod)),
    "T1-7: no outline test at the client": (check_a_cooperative_zone_with_crossing_edges_is_an_anomaly,
                                           _geometry_without_polygon_test(client_mod)),
    "T1-7: no alert for a shape": (check_a_boundary_map_with_a_shape_that_is_not_a_polygon_raises_an_alert, _no_alert_for_a_shape),
    "T1-7: no schema test of a boundary-map file": (check_a_boundary_map_that_fails_the_schema_is_not_used, _boundary_map_schema_not_tested),
    "T1-9: the operator the OIS no longer answers for left out": (
        check_an_operator_the_ois_no_longer_answers_for_is_not_complete_since_the_receipt, _receipt_operator_left_out),
    "T1-10: no identification in the fleet file": (check_the_fleet_file_holds_an_identification_for_every_flight,
                                                  _no_identification_in_the_fleet),
    "T1-12: the lease of a check-out's receipt not tested": (check_a_check_out_receipt_is_judged_on_its_lease_and_on_its_operators,
                                                            _check_out_lease_not_tested),
    "T1-12: the operators of a check-out's receipt not tested": (check_a_check_out_receipt_is_judged_on_its_lease_and_on_its_operators,
                                                                _check_out_operators_not_tested),
    "T1-12: a report owed for a discarded signed error": (check_no_fault_report_is_owed_where_a_vector_says_so,
                                                         _report_owed_for_a_discarded_signed_error),
    "T1-13: a client vector built on the OIS's context": (check_the_contexts_of_the_client_vectors,
                                                         _operators_of_a_receipt_of_the_check_in_left_on_a_client_vector),
    "T1-13: a manifest that prefers a version the client does not support": (check_the_contexts_of_the_client_vectors,
                                                                            _manifest_prefers_a_version_not_supported),
}


@pytest.mark.parametrize("name", list(MUTATIONS))
def test_mutation_turns_the_check_red(name, monkeypatch, tmp_path):
    check, apply = MUTATIONS[name]
    kwargs = apply(monkeypatch, tmp_path / "mutant")
    with pytest.raises(AssertionError):
        check(**kwargs)


# ----------------------------------------------------------------------------------------------------- T3: checks and mutants
from sbtools.verifier import areas as areas_mod, identification as identification_mod  # noqa: E402


def _wrap_dispatch(keys, edit):
    def mutant(mp, tmp_path):
        for key in keys:
            real = DISPATCH[key]

            def wrapped(vector, held, real=real):
                return edit(vector, held, real(vector, held))

            mp.setitem(DISPATCH, key, wrapped)
        return {}

    return mutant


def _src(module_func, old: str, new: str, key=None, name=None, module=None):
    """A mutant that compiles `module_func` again with one change and puts it where it is called from."""
    def mutant(mp, tmp_path):
        fn = _source_mutant(module_func, old, new)
        if key is not None:
            mp.setitem(DISPATCH, key, fn)
        else:
            mp.setattr(module, name, fn)
        return {}

    return mutant


def check_gate_1_either_order_and_gate_6_rate_before_cost(**_):
    """SB-0621, SB-0645, SB-0647, SB-0648, SB-0151 (T3-1; TV-AQ-190 to 192, TV-AQ-015, 016, 017, 062, 001): a query over the size cap
    and from an address over its rate limit is refused at gate 1, unsigned, whichever of the two refusals; one within 5 s of the
    last accepted and with 65 credentials is 429 rate-limited at gate 6, the rate before the cost; 64 credentials and one
    authorization that cannot be read are 65 and 413 too-complex. The `jti` is recorded once the query passes the rate and cost
    limits of gate 6: not for a 429 or a too-complex refusal, for the crossing-edges refusal that follows, for gate 7 and for an acceptance."""
    out = run("aq", 190)
    assert (out["outcome"], out.get("gate"), out.get("signed")) == ("refused", 1, False) and set(vec("aq", 190)["expected"]) == {"outcome", "gate", "signed"}
    out = run("aq", 191)
    assert (out.get("status"), out.get("code"), out.get("gate"), out.get("signed")) == (429, "rate-limited", 6, False)
    out = run("aq", 192)
    assert (out.get("status"), out.get("code"), out.get("gate"), out.get("signed")) == (413, "too-complex", 6, True)
    for n, recorded in ((15, False), (16, False), (113, False), (191, False), (192, False), (62, True), (17, True), (1, True)):
        assert run("aq", n).get("jti_recorded") is recorded, n
        assert vec("aq", n)["expected"]["jti_recorded"] is recorded, n
    assert agrees("aq", 190) == [] and agrees("aq", 191) == [] and agrees("aq", 192) == []


def check_the_area_applied_warns_once_and_by_the_rule(**_):
    """SB-0685, SB-0657, SB-0673, SB-0659 (T3-2; TV-AQ-193 to 197): two valid chains under one root credential that lose XAAB to the cut give
    one capped warning; a region that every link names and the version read does not hold is capped, and the chain's `capped` names it;
    a region only the credential names, which the cut removes, gets no warning; under `all`, an area wholly inside what a chain allows
    does not extend beyond it and one that reaches beyond does; a named region the credential grants by name and the delegation by a
    polygon that contains its shape is kept."""
    c1 = det_uuid("C1")
    capped = lambda region: {"code": "region-dropped", "reason": "capped", "region": region, "jti": c1}  # noqa: E731
    out = run("aq", 193)
    assert out.get("warnings") == [capped("XAAB")] and len(out.get("chains", [])) == 2
    out = run("aq", 194)
    assert out.get("warnings") == [capped("XAAC")] and out.get("chains", [{}])[0].get("capped") == ["XAAC"]
    assert out["chains"][0]["boundary_map"] == "bm-3"
    assert run("aq", 195).get("warnings") == [capped("XAAB")]
    assert {(a["zone"], a["extends_beyond"]) for a in run("aq", 196).get("cooperative_zones", [])} == {
        (det_uuid("area:CI1"), False), (det_uuid("area:CB1"), True)}
    assert run("aq", 197).get("items") == [{"index": 0, "status": "kept"}]
    for n in range(193, 198):
        assert agrees("aq", n) == [], n


def check_a_list_signed_again_is_no_conflict_and_a_signer_failing_twice_is_revoked(**_):
    """SB-0538, SB-0135, README reasons (T3-3; TV-LIST-061, TV-LIST-062): a copy with the seq and the claims of the copy held, signed
    again with another x5c (its bytes differ), is not taken, `sequence`, the held copy kept, and no alert; a copy whose signer's
    certificate is both expired and revoked is discarded as `signer-revoked`, the first of the reasons."""
    out = run("list", 61)
    assert (out["outcome"], out.get("reason"), out["held"]["seq"]) == ("kept", "sequence", 12) and out.get("alert") is None
    assert vec("list", 61)["input"]["body"] != vec("list", 61)["context"]["held_copies"] and "alert" in vec("list", 61)["expected"]
    out = run("list", 62)
    assert (out["outcome"], out["reason"], out["held"]["seq"]) == ("kept", "signer-revoked", 31)


def check_the_check_in_checks(**_):
    """SB-0151, SB-0564, SB-0565, SB-0567, SB-0907, SB-1321 (T3-4; TV-CI-036, 024, 067, 070, 140 to 144, TV-ERR-033): the `jti` of a check-in is
    recorded once it passes the per-OIS limit (a check-out once its signature validates); a receipt's operators are compared as whole
    entries, in any order; no report goes to an address that does not end in the check-in path; a refusal names a statement only
    when a tester was looked up in it; the highest version is by number; the receipt keeps the operators whole."""
    for n, recorded in ((36, True), (24, False), (67, True), (70, True)):
        assert run("ci", n).get("jti_recorded") is recorded and vec("ci", n)["expected"]["jti_recorded"] is recorded, n
    assert (run("ci", 140).get("fault_report") or {}).get("code") == "content-invalid"
    assert run("ci", 141) == {"outcome": "accepted"} or run("ci", 141).get("outcome") == "accepted"
    out = run("ci", 142)
    assert out["outcome"] == "discarded" and out.get("fault_report") is None
    assert run("err", 33).get("relied_on", {}).get("authority_statements") == []
    plan = run("ci", 143)
    assert {c["client"]: c["version"] for c in plan.get("check_ins", [])} == {"urn:sb:test:client-v": {"core": "0.1"}, "urn:sb:test:client-w": {"core": "0.0"}}
    out = run("ci", 144)
    assert out.get("receipt", {}).get("operator_entries") == [{"id": "urn:sb:test:operator-a"}, {"id": "urn:sb:test:operator-b", "freshness_s": 120}]
    for suite, n in (("ci", 140), ("ci", 141), ("ci", 142), ("ci", 143), ("ci", 144), ("err", 33)):
        assert agrees(suite, n) == [], (suite, n)


def check_the_clients_checks_of_an_answer(**_):
    """SB-0692, SB-0696, SB-5606, SB-5611, SB-5620 (T3-5; TV-AQ-198 to 204): a chain of area_applied naming an authorization the request did
    not carry, and a request item it does not name, are anomalies (`chain`, `item`: area-applied); a cooperative zone past its end
    time at the answer's iat is an anomaly; a chain of which a link does not grant positions, or is out of date at the iat, counts for
    nothing, so a flight tagged only with its root credential is an anomaly; an answer that names a newer statement than the client
    holds is a stale view, with no report; two spellings of one endpoint are one."""
    f1 = det_uuid("flight:F1")
    assert run("aq", 198).get("anomalies") == [{"chain": 1, "reason": "area-applied"}]
    assert run("aq", 199).get("anomalies") == [{"item": 1, "reason": "area-applied"}]
    assert run("aq", 200).get("anomalies") == [{"zone": det_uuid("area:CP1"), "reason": "area"}]
    for n in (201, 202):
        assert run("aq", n).get("anomalies") == [{"flight": f1, "reason": "area"}] and run("aq", n).get("fault_report") == "content-invalid", n
    out = run("aq", 203)
    stale = (out.get("stale_view") or [{"answer_seq": 0, "held_seq": 1}])[0]
    assert stale["answer_seq"] > stale["held_seq"] and out.get("fault_report") is None
    assert run("aq", 204).get("anomalies") == []
    for n in range(198, 205):
        assert agrees("aq", n) == [], n


def check_identification_with_no_aircraft_and_the_same_gates(**_):
    """SB-0732, SB-0711, SB-0712, SB-0717, SB-0685 (T3-6, T3-6b; TV-ID-070 to 073): a flight whose Identification holds no aircraft, or that
    has none, is identified with `aircraft` false, not not-available; an identification query within 5 s of the last and with 501 IDs
    is 429 rate-limited, the rate before the cost; two kept chains under one root credential that lose XAAB to the cut give one
    capped warning."""
    for n, fid in ((70, "A1"), (71, "A2")):
        (r,) = run("id", n)["results"]
        assert (r["id"], r["status"], r.get("aircraft")) == (det_uuid("flight:" + fid), "identified", False), n
    out = run("id", 72)
    assert (out.get("status"), out.get("code"), out.get("gate"), out.get("signed"), out.get("jti_recorded")) == (429, "rate-limited", 6, False, False)
    assert run("id", 73).get("warnings") == [{"code": "region-dropped", "reason": "capped", "region": "XAAB", "jti": det_uuid("C1")}]
    for n in range(70, 74):
        assert agrees("id", n) == [], n


def check_retry_after_gives_the_seconds_left(**_):
    """SB-0908 (T3-7; TV-AQ-015, TV-CI-024, TV-ERR-013, TV-ID-011): the Retry-After of a limit per sender is in whole seconds, at
    least 1: 5 - 3 = 2 s for a query 3 s after the last, 60 - 59 = 1 s for a check-in and a fault report 59 s after the last; a limit per
    address gives none (no rule gives its length)."""
    assert run("aq", 15).get("retry_after_s") == 2 and run("ci", 24).get("retry_after_s") == 1
    assert run("err", 13).get("retry_after_s") == 1 and run("id", 11).get("retry_after_s") == 1
    for suite, n in (("aq", 50), ("ci", 3), ("err", 2)):
        assert "retry_after_s" not in run(suite, n), (suite, n)
    for suite, n in (("aq", 15), ("ci", 24), ("err", 13), ("id", 11)):
        assert agrees(suite, n) == [], (suite, n)


T3_CHECKS = [check_gate_1_either_order_and_gate_6_rate_before_cost, check_the_area_applied_warns_once_and_by_the_rule,
             check_a_list_signed_again_is_no_conflict_and_a_signer_failing_twice_is_revoked, check_the_check_in_checks,
             check_the_clients_checks_of_an_answer, check_identification_with_no_aircraft_and_the_same_gates,
             check_retry_after_gives_the_seconds_left]
G1, A2, L3, C4, Q5, I6, R7 = T3_CHECKS


def _chain_post_init(capped_rule):
    def mutant(mp, tmp_path):
        def post(self):
            common = [r for r in self.links[0].names if all(r in link.names for link in self.links[1:])]
            self.by_name = [r for r in common if r in self.usable]
            self.capped = capped_rule(self, common)

        mp.setattr(areas_mod.Chain, "__post_init__", post)
        return {}

    return mutant


def _jti_edit(fn):
    def edit(vector, held, out):
        value = fn(out)
        return out if value is None else {**out, "jti_recorded": value}

    return _wrap_dispatch([("ois", "area-query")], edit)


def _extends_always_under_all(vector, held, out):
    if out.get("outcome") == "accepted" and jws.parse(vector["input"]["body"]).claims["query"]["areas"] == "all":
        out = {**out, "cooperative_zones": [{**a, "extends_beyond": True} for a in out["cooperative_zones"]]}
    return out


def _answer_not_available(vector, held, out):
    if out.get("outcome") == "accepted":
        out = {**out, "results": [{"id": r["id"], "status": "not-available"} if r.get("aircraft") is False and r["status"] == "identified" else r
                                  for r in out["results"]]}
    return out


def _fixed_retry_after(vector, held, out):
    return {**out, "retry_after_s": 5} if "retry_after_s" in out else out


def _reasons_reversed(mp, tmp_path):
    real = lists_mod._signer_over_time
    mp.setattr(lists_mod, "_signer_over_time", lambda held, signer, fetched_at: "signer-expired" if signer.expired else real(held, signer, fetched_at))
    return {}


T3_MUTATIONS = {
    "T3-1: cost before rate": (G1, _src(ois_mod.compute_ois, "if last is not None and time - last < MIN_INTERVAL:",
                                        'if last is not None and time - last < MIN_INTERVAL and len(claims["authorizations"]) <= 64:',
                                        key=("ois", "area-query"))),
    "T3-1: only the readable credentials counted": (G1, _src(ois_mod.compute_ois, "        except jws.JwsError:\n            return True",
                                                             "        except jws.JwsError:\n            return False", key=("ois", "area-query"))),
    "T3-1: the jti recorded at gate 5": (G1, _jti_edit(lambda out: True if out.get("code") == "too-complex" else None)),
    "T3-1: the jti recorded only on acceptance": (G1, _jti_edit(lambda out: out["outcome"] == "accepted")),
    "T3-2: a warning per chain": (A2, lambda mp, tmp: mp.setattr(ois_mod, "once", lambda warnings: warnings) or {}),
    "T3-2: warn only for regions the version holds": (A2, _chain_post_init(
        lambda self, common: [r for r in common if r not in self.usable and self.bmap.state_of(r) is not None])),
    "T3-2: warn for any link's region": (A2, _chain_post_init(
        lambda self, common: [r for link in self.links for r in link.names if r not in self.usable])),
    "T3-2: extends_beyond always true under all": (A2, _wrap_dispatch([("ois", "area-query")], _extends_always_under_all)),
    "T3-2: every link must name the region": (A2, _src(areas_mod._relation, "elif item.region is not None:\n            i, m = _against(item.shapes, link.polygons)",
                                                       "elif item.region is not None:\n            i = m = False", name="_relation", module=areas_mod)),
    "T3-3: the bytes compared": (L3, _src(lists_mod.compute_list, 'clash = any(claims["seq"] == c["seq"] and claims != c for c, _ in copies)',
                                          'clash = any(claims["seq"] == c["seq"] for c, _ in copies)', key=("ois", "list"))),
    "T3-3: the reverse order of reasons": (L3, _reasons_reversed),
    "T3-4: a check-in's jti recorded only on acceptance": (C4, _wrap_dispatch([("client", "check-in")], lambda v, h, out: {**out, "jti_recorded": out["outcome"] == "accepted"})),
    "T3-4: operators compared by ID only": (C4, _src(checkin_mod.compute_ois_receipt, "whole = lambda entries: sorted(json.dumps(o, sort_keys=True) for o in entries)",
                                                    'whole = lambda entries: sorted(o["id"] for o in entries)', key=("ois", "receipt"))),
    "T3-4: operators compared in order": (C4, _src(checkin_mod.compute_ois_receipt, "whole = lambda entries: sorted(json.dumps(o, sort_keys=True) for o in entries)",
                                                  "whole = lambda entries: [json.dumps(o, sort_keys=True) for o in entries]", key=("ois", "receipt"))),
    "T3-4: always report": (C4, _src(checkin_mod.compute_ois_receipt, "if not inp[\"answered_from\"].endswith(CHECK_IN_PATH):", "if False:", key=("ois", "receipt"))),
    "T3-4: the statement named whenever a certificate is carried": (C4, _src(
        checkin_mod._compliance_valid, "    except jws.JwsError:\n        return False\n    claims = parsed.claims",
        '    except jws.JwsError:\n        if statement is not None:\n            held.note(held.used_statements, (authority, statement["seq"]))\n        return False\n    claims = parsed.claims',
        name="_compliance_valid", module=checkin_mod)),
    "T3-4: the manifest's first": (C4, _src(checkin_mod._highest_common, "if best_key is None or key > best_key:", "if best_key is None:",
                                            name="_highest_common", module=checkin_mod)),
    "T3-4: the IDs of the operators echoed alone": (C4, _src(checkin_mod.compute_client_check_in, '"operator_entries": [dict(o) for o in claims["operators"]]',
                                                            '"operator_entries": [{"id": o["id"]} for o in claims["operators"]]', key=("client", "check-in"))),
    "T3-5: a chain not carried counted for nothing, silently": (Q5, _src(client_mod.compute_client,
        '# SB-0696: a chain naming an authorization the request did not carry\n            anomalies.append({"chain": position, "reason": "area-applied"})',
        "# SB-0696: a chain naming an authorization the request did not carry\n            pass", key=("client", "area-answer"))),
    "T3-5: an item not named counted for nothing, silently": (Q5, _src(client_mod.compute_client,
        'anomalies += [{"item": i, "reason": "area-applied"} for i in range(len(items_in)) if i not in named]  # SB-0696', "pass", key=("client", "area-answer"))),
    "T3-5: no end-time test of a cooperative zone": (Q5, _src(client_mod.compute_client, 'in_time = view.time_end >= claims["iat"]', "in_time = True",
                                                              key=("client", "area-answer"))),
    "T3-5: a chain not granting positions or not in date counted": (Q5, _src(
        client_mod.compute_client, 'if any("positions" not in lk.claims.get("scopes", []) or not lk.claims["nbf"] <= claims["iat"] <= lk.claims["exp"] for lk in links):',
        "if False:", key=("client", "area-answer"))),
    "T3-5: only a newer held copy a stale view": (Q5, _src(client_mod.stale_view, 'mine["seq"] != answer_seq', 'mine["seq"] > answer_seq',
                                                           name="stale_view", module=client_mod)),
    "T3-5: endpoints compared as exact text": (Q5, lambda mp, tmp: mp.setattr(envelope_mod, "same_endpoint", lambda a, b: a == b) or {}),
    "T3-6: a flight with no aircraft not available": (I6, _wrap_dispatch([("ois", "id-query")], _answer_not_available)),
    "T3-6b: cost before rate": (I6, _src(identification_mod.compute_ois_id, "if last is not None and time - last < MIN_INTERVAL:",
        'if last is not None and time - last < MIN_INTERVAL and len(claims["query"].get("flight_ids", [])) + len(claims["query"].get("zone_ids", [])) <= MAX_IDS:',
        key=("ois", "id-query"))),
    "T3-6b: a warning per chain": (I6, lambda mp, tmp: mp.setattr(identification_mod, "once", lambda warnings: warnings) or {}),
    "T3-7: a fixed Retry-After": (R7, _wrap_dispatch([("ois", "area-query")], _fixed_retry_after)),
}



@pytest.mark.parametrize("check", T3_CHECKS, ids=lambda c: c.__name__)
def test_the_t3_check_holds_on_the_real_verifier(check):
    check()


@pytest.mark.parametrize("name", list(T3_MUTATIONS))
def test_t3_mutation_turns_the_check_red(name, monkeypatch, tmp_path):
    check, apply = T3_MUTATIONS[name]
    kwargs = apply(monkeypatch, tmp_path / "mutant")
    with pytest.raises(AssertionError):
        check(**kwargs)


# ------------------------------------------------------------------------------------------------------------ T4
import copy as _copy  # noqa: E402

from sbtools.verifier import faults as faults_mod  # noqa: E402


def check_a_client_takes_a_fault_report_only_from_an_ois_it_holds_a_check_in_from(**_):
    """SB-0941, README `check_ins_held` (T4-1; TV-ERR-032): a context is everything the receiver holds. A client that holds OIS X's
    check-in accepts a fault report from it, whatever its certificate's level; the same context without `check_ins_held` holds
    none, and the report is refused 401 unauthenticated at gate 3."""
    out = run("err", 32)
    assert out["outcome"] == "accepted" and vec("err", 32)["context"]["check_ins_held"][0]["ois"] == "urn:sb:test:ois-x"
    v = _copy.deepcopy(vec("err", 32))
    del v["context"]["check_ins_held"]
    refused = compute(v, REPO)
    assert (refused["outcome"], refused.get("status"), refused.get("gate")) == ("refused", 401, 3)


def check_a_check_in_is_written_in_a_version_the_ois_names(**_):
    """SB-1321, SB-1310 (T4-2; TV-CI-143, TV-CI-145): the manifest lists core 0.0 then 0.1, both preferred. An OIS that names both
    among the versions it supports writes the check-in in core 0.1; one that names core 0.0 alone, in core 0.0."""
    assert {c["client"]: c["version"] for c in run("ci", 143)["check_ins"]}["urn:sb:test:client-v"] == {"core": "0.1"}
    assert vec("ci", 143)["context"]["supported_versions"] == [{"core": "0.0"}, {"core": "0.1"}]
    assert {c["client"]: c["version"] for c in run("ci", 145)["check_ins"]}["urn:sb:test:client-v"] == {"core": "0.0"}
    assert vec("ci", 145)["context"]["supported_versions"] == [{"core": "0.0"}]


def check_an_area_gives_an_aircraft_only_when_the_fleet_holds_one(**_):
    """SB-0733, SB-0732 (T4-3; TV-ID-048, TV-ID-074): CA9 belongs to one flight, F31, which the fleet holds with an Identification
    that gives an aircraft: `aircraft` true; CA10 belongs to one flight, F32, whose Identification has the operator part alone:
    identified, `aircraft` false."""
    (r,) = [r for r in run("id", 48)["results"] if r["status"] == "identified"]
    assert r.get("aircraft") is True
    (r,) = run("id", 74)["results"]
    assert (r["status"], r.get("aircraft")) == ("identified", False)
    fleet = json.loads((VEC / "fixtures" / "derived" / "id" / "idf.fleet.json").read_text(encoding="utf-8"))
    by_id = {f["flight_id"]: f for f in fleet["flights"]}
    assert "aircraft" in by_id[det_uuid("flight:F31")]["identification"] and "aircraft" not in by_id[det_uuid("flight:F32")]["identification"]


def check_a_chain_whose_authorizations_form_no_chain_is_an_anomaly(**_):
    """SB-0696 (T4-4; TV-AQ-205): the answer states C1, D1 and a chain CB2 with D1, whose authorizations the request carried: D1
    derives from C1's series, not CB2's, so they form no chain: anomaly `chain` 1, area-applied, reported content-invalid."""
    out = run("aq", 205)
    assert out["anomalies"] == [{"chain": 1, "reason": "area-applied"}] and out.get("fault_report") == "content-invalid"


T4_CHECKS = [check_a_client_takes_a_fault_report_only_from_an_ois_it_holds_a_check_in_from, check_a_check_in_is_written_in_a_version_the_ois_names,
             check_an_area_gives_an_aircraft_only_when_the_fleet_holds_one, check_a_chain_whose_authorizations_form_no_chain_is_an_anomaly]
F4, V4, AC4, CH4 = T4_CHECKS

T4_MUTATIONS = {
    "T4-1: the lenient reading of a context with no check_ins_held": (F4, _src(
        faults_mod.compute_fault_report, 'if not ois and iss not in {e["ois"] for e in ctx.get("check_ins_held", [])}:',
        'if not ois and "check_ins_held" in ctx and iss not in {e["ois"] for e in ctx["check_ins_held"]}:', key=("client", "fault-report"))),
    "T4-2: a check-in written in any minor of a supported major": (V4, _src(
        checkin_mod._highest_common, ' or m["core"] not in {v["core"] for v in supported}', "", name="_highest_common", module=checkin_mod)),
    "T4-3: aircraft by the flight count alone": (AC4, _src(
        identification_mod.compute_ois_id, "len(ar.flight_ids) == 1 and payloads.has_aircraft(ident)", "len(ar.flight_ids) == 1",
        key=("ois", "id-query"))),
    "T4-4: any two carried authorizations a chain": (CH4, lambda mp, tmp: mp.setattr(client_mod, "_forms_chain", lambda links: True) or {}),
}


@pytest.mark.parametrize("check", T4_CHECKS, ids=lambda c: c.__name__)
def test_the_t4_check_holds_on_the_real_verifier(check):
    check()


@pytest.mark.parametrize("name", list(T4_MUTATIONS))
def test_t4_mutation_turns_the_check_red(name, monkeypatch, tmp_path):
    check, apply = T4_MUTATIONS[name]
    kwargs = apply(monkeypatch, tmp_path / "mutant")
    with pytest.raises(AssertionError):
        check(**kwargs)
