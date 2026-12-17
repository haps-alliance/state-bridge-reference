"""The verifier as decision 0055 settles it (the rulings of the phase 4 review), point by point.

Each test builds its vector in memory from an existing one: a body re-signed with the test PKI, a context edited, a
statement or a fleet written under pytest's tmp_path (a context path may be absolute). No file is written in the
repository. The docstring of each test names the mutation that must turn it red.

Points the verifier does not model, with no test: 9 (one check-in a minute counts from the last check-in not refused for
rate: the verifier reads the time of the last check-in from the context's `last_check_in`, and a check-out never reaches
the rate step), 14 and 31 (no lease is judged against the clock: `lease_until` is only compared with `iat` + 24 h).
"""
from __future__ import annotations

import copy
import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from conftest import REPO
from protocol_helpers import VREL, WORLD, anchors_and_crls
from sbtools import certcheck, jws, pki as pkimod
from sbtools.verifier import compute, envelope, held as _held

BUILT = pkimod.build(WORLD["pki"])
T = WORLD["time"]
SUITES = REPO / VREL / "suites"
BY_THUMB = {i.thumbprint: name for name, i in BUILT.identities.items()}
CLIENT_V = "urn:sb:test:client-v"
AUTHORITY_A = "urn:sb:test:authority-a"
ROOT_CRED = "994d0bfd-40b3-445b-ba09-2547740d9535"
BIG = {"vertices": [{"lat": -10, "lng": -10}, {"lat": -10, "lng": 10}, {"lat": 10, "lng": 10}, {"lat": 10, "lng": -10}]}
XAAA_ONLY = [{"region": "XAAA", "basis": "ats"}]
ALL_THREE = [{"region": r, "basis": "ats"} for r in ("XAAA", "XAAB", "XAAC")]
ALL_CAPPED = [{"region": r, "basis": "ats", "cap": ["identification"]} for r in ("XAAA", "XAAB", "XAAC")]
CREDENTIAL_BY_POLYGON = {"polygons": [BIG]}
FLIGHT_A = "148e5008-b74e-4ae6-b8a8-56e8d1c18cd4"  # (1.0, 1.0): in XAAA
FLIGHT_B = "b69bf6ce-3521-4b32-89c8-7257b4961cdc"  # (2.5, 1.0): in XAAC, 30 NM north of XAAA
FLIGHT_C = "ecf0fc91-2a3d-402c-bbc7-21aac352e974"  # (3.7, 1.0): in XAAC


def vec(suite: str, n: int) -> dict:
    return json.loads((SUITES / suite / f"TV-{suite.upper()}-{n:03d}.json").read_text(encoding="utf-8"))


def run(v: dict) -> dict:
    return compute(v, REPO)


def resign(compact: str, edit=None, header_edit=None, signer: str | None = None) -> str:
    parsed = jws.parse(compact)
    claims, header = copy.deepcopy(parsed.claims), copy.deepcopy(parsed.header)
    name = signer or BY_THUMB[header["x5t#S256"]]
    if signer:
        header.update({k: v for k, v in BUILT.header(signer, header["typ"]).items() if k != "typ"})
    if edit:
        edit(claims)
    if header_edit:
        header_edit(header)
    return jws.sign(header, claims, BUILT.identities[name].key)


def with_body(v: dict, body: str) -> dict:
    v = copy.deepcopy(v)
    v["input"]["body"] = body
    return v


def with_response(v: dict, body: str) -> dict:
    v = copy.deepcopy(v)
    v["input"]["response"] = {**v["input"]["response"], "body": body}
    return v


def with_context(v: dict, **ctx) -> dict:
    v = copy.deepcopy(v)
    v["context"].update(ctx)
    return v


def _sha(compact: str) -> str:
    return jws.b64url(hashlib.sha256(compact.encode("ascii")).digest())


def _write(tmp_path: Path, name: str, text: str) -> str:
    p = tmp_path / name
    p.write_text(text, encoding="ascii")
    return str(p)


def _statement(tmp_path: Path, regions: list[dict], seq: int = 7) -> str:
    """State A's statement re-signed with other regions (and seq), as an absolute path a context may name."""
    text = (REPO / VREL / "fixtures/lists/state-a-statement-7.jws").read_text(encoding="ascii").strip()
    return _write(tmp_path, f"statement-{seq}.jws", resign(text, lambda c: c.update(regions=regions, seq=seq)))


def _with_statement(v: dict, path: str) -> dict:
    v = copy.deepcopy(v)
    for state in v["context"]["states"]:
        if AUTHORITY_A in state["authorities"]:
            state["statements"] = [path]
    return v


# ------------------------------------------------------------------------------- point 6: the polygon cut
def _ois_by_polygon(v: dict, airspace: dict, areas) -> dict:
    """TV-AQ-001 with the credential given to Client V itself, its airspace as given, and the query's areas as given."""
    def edit(c):
        def credential(a):
            a["sub"], a["airspace"] = CLIENT_V, airspace

        c["authorizations"] = [resign(c["authorizations"][0], credential)]
        c["query"]["areas"] = areas

    return with_body(v, resign(v["input"]["body"], edit))


def _client_by_polygon(airspace: dict, flights: list[tuple[float, float]], areas="all") -> dict:
    """TV-AQ-023 with the credential given to Client V, its airspace as given, one chain, and the flights given, each
    claiming that credential. The answer is re-bound to the new request."""
    v = vec("aq", 23)

    def edit_request(c):
        def credential(a):
            a["sub"], a["airspace"] = CLIENT_V, airspace

        c["authorizations"] = [resign(c["authorizations"][0], credential)]
        c["query"]["areas"] = areas

    request = resign(v["input"]["request"], edit_request)

    def edit_answer(c):
        c["request"]["sha256"] = _sha(request)
        c["accepted"] = [a for a in c["accepted"] if a["jti"] == ROOT_CRED]
        c["area_applied"] = {
            "items": [] if areas == "all" else [{"index": 0, "status": "kept"}],
            "chains": [{"authorizations": [ROOT_CRED], "regions": [], "capped": [], "boundary_map": "bm-1"}]}
        template, c["flights"] = c["flights"][0], []
        for i, (lat, lng) in enumerate(flights):
            f = copy.deepcopy(template)
            f["position"]["position"].update(lat=lat, lng=lng)
            f["position"]["flight_id"] = str(uuid.uuid5(uuid.NAMESPACE_URL, f"0055-flight-{i}"))
            f["credentials"] = [ROOT_CRED]
            c["flights"].append(f)

    v["input"]["request"] = request
    return with_response(v, resign(v["input"]["response"]["body"], edit_answer))


def test_a_flight_inside_a_polygon_but_outside_every_region_of_its_authority_is_not_returned(tmp_path):
    """Red if Chain.all_shape_sets (areas.py) stops adding the authority's cut, or Chain.pseudo_shapes drops the
    statement's regions: the flights at (2.5, 1.0) and (3.7, 1.0), inside the credential's polygon and outside XAAA's own
    shape, would then be returned under a statement that gives XAAA alone (decision 0056: the shape has no buffer, so the
    first, 30 NM north of XAAA, is as outside as the second; red too if the cut counted the polygon inside XAAA widened).
    The same flights are returned under a statement that gives XAAC."""
    only = run(_with_statement(_ois_by_polygon(vec("aq", 1), CREDENTIAL_BY_POLYGON, "all"), _statement(tmp_path, XAAA_ONLY)))
    assert only["outcome"] == "accepted" and only["flights"] == [FLIGHT_A], only
    full = run(_ois_by_polygon(vec("aq", 1), CREDENTIAL_BY_POLYGON, "all"))
    assert FLIGHT_C in full["flights"] and FLIGHT_B in full["flights"], full


def test_a_polygon_never_grants_more_than_naming_the_regions_would(tmp_path):
    """Red if the polygon route returns a flight or a cooperative zone that the same credential naming the statement's
    regions does not (here under two statements): the flights and areas of a polygon credential and of one naming the
    regions of the statement must be the same."""
    for regions in (XAAA_ONLY, ALL_THREE):
        named = [r["region"] for r in regions]
        path = _statement(tmp_path, regions)
        by_polygon = run(_with_statement(_ois_by_polygon(vec("aq", 1), CREDENTIAL_BY_POLYGON, "all"), path))
        by_name = run(_with_statement(_ois_by_polygon(vec("aq", 1), {"regions": named}, "all"), path))
        for key in ("flights", "cooperative_zones", "flight_credentials"):
            assert by_polygon[key] == by_name[key], (named, key)


def test_an_authority_with_no_current_region_grants_nothing_by_polygon(tmp_path):
    """Red if a polygon is taken as drawn when the authority's usable regions are empty (every region capped to
    identification): the query is refused `area-outside-scope`, and a client's rerun reports every flight."""
    path = _statement(tmp_path, ALL_CAPPED)
    out = run(_with_statement(_ois_by_polygon(vec("aq", 1), CREDENTIAL_BY_POLYGON, "all"), path))
    assert out["outcome"] == "refused" and out["code"] == "area-outside-scope", out
    answer = run(_with_statement(_client_by_polygon(CREDENTIAL_BY_POLYGON, [(1.0, 1.0)]), path))
    assert [a["reason"] for a in answer["anomalies"]] == ["area"] and answer["fault_report"] == "content-invalid", answer


def test_a_request_item_is_classified_against_a_polygon_only_where_it_is_inside_both(tmp_path):
    """Red if classify (areas.py) tests a polygon item against the credential's polygon alone: an item far from every
    region of the authority, inside the polygon, would then be kept; it must be dropped (and the one inside both is kept)."""
    def box(lat, lng):
        return {"polygon": {"vertices": [{"lat": lat, "lng": lng}, {"lat": lat, "lng": lng + 0.2},
                                          {"lat": lat + 0.2, "lng": lng + 0.2}, {"lat": lat + 0.2, "lng": lng}]}}

    path = _statement(tmp_path, XAAA_ONLY)
    inside_both = run(_with_statement(_ois_by_polygon(vec("aq", 1), CREDENTIAL_BY_POLYGON, [box(1.0, 1.0)]), path))
    assert inside_both["items"] == [{"index": 0, "status": "kept"}], inside_both
    outside_cut = run(_with_statement(_ois_by_polygon(vec("aq", 1), CREDENTIAL_BY_POLYGON, [box(30.0, 30.0)]), path))
    assert outside_cut["outcome"] == "refused" and outside_cut["code"] == "area-outside-scope", outside_cut


def test_the_clients_rerun_agrees_with_the_ois_on_a_polygon(tmp_path):
    """Red if the client's rerun (client.compute_client through flight_chains) skips the cut for a polygon, or reads XAAA
    widened by 50 NM again: the flights at (2.5, 1.0), 30 NM north of XAAA, and (3.7, 1.0) are anomalies under a statement
    that gives XAAA alone (decision 0056), and none under one that gives XAAC; the flight inside both is never one."""
    flights = [(1.0, 1.0), (2.5, 1.0), (3.7, 1.0)]
    only = run(_with_statement(_client_by_polygon(CREDENTIAL_BY_POLYGON, flights), _statement(tmp_path, XAAA_ONLY)))
    assert [a["reason"] for a in only["anomalies"]] == ["area", "area"] and only["fault_report"] == "content-invalid", only
    assert run(_client_by_polygon(CREDENTIAL_BY_POLYGON, flights)) == {"outcome": "accepted", "anomalies": []}


# ------------------------------------------------------------------------------- point 3: an authorization's order
def _auth_reason(claims_edit) -> str:
    v = vec("aq", 1)

    def edit(c):
        c["authorizations"][0] = resign(c["authorizations"][0], claims_edit)

    out = run(with_body(v, resign(v["input"]["body"], edit)))
    rows = out["rejected"] if out["outcome"] == "refused" else [w for w in out["warnings"] if w["code"] == "credential-rejected"]
    return next(r["reason"] for r in rows if r["index"] == 0)


def test_an_authorization_is_read_sb_ver_then_unknown_claim_then_purpose_then_the_rest():
    """Red if `examine` (ois.py) reads the unknown claim or the purpose before the sb_ver's format, or the purpose before
    the unknown claim, or leaves the rest of the schema ahead of the purpose."""
    def bad_ver(c):
        c.update(sb_ver="0.0", surprise=1)
        c.pop("purpose")

    assert _auth_reason(bad_ver) == "malformed"  # an sb_ver that fails its schema beats an unknown claim and a missing purpose
    assert _auth_reason(lambda c: (c.update(surprise=1), c.pop("purpose"))) == "unknown-claim"
    assert _auth_reason(lambda c: c.pop("purpose")) == "wrong-purpose"
    assert _auth_reason(lambda c: (c.pop("purpose"), c.pop("scopes"))) == "wrong-purpose"  # the purpose before the rest
    assert _auth_reason(lambda c: c.pop("scopes")) == "malformed"


# ------------------------------------------------------------------------------- point 2: a core major not supported
def test_an_answer_naming_a_core_major_the_client_does_not_support_is_malformed():
    """Red if read_answer (client.py) leaves out the core-major test: an area answer and an identification answer whose
    sb_ver is well formed and names core 9.0 must be discarded `malformed`; core 0.1 (same major) is still accepted."""
    for v in (vec("aq", 23), vec("id", 34)):
        body = v["input"]["response"]["body"]
        out = run(with_response(v, resign(body, lambda c: c.update(sb_ver={"core": "9.0"}))))
        assert out == {"outcome": "discarded", "fault_report": "malformed"}, out
        assert run(with_response(v, resign(body, lambda c: c.update(sb_ver={"core": "0.1"}))))["outcome"] == "accepted"


def test_core_supported_reads_the_major_only():
    """Red if envelope.core_supported compares the whole version, or reads the profiles."""
    sup = [{"core": "0.0"}]
    assert envelope.core_supported({"core": "0.7"}, sup) and envelope.core_supported({"core": "0.0", "profiles": {"xa": "3.0"}}, sup)
    assert not envelope.core_supported({"core": "1.0"}, sup) and not envelope.core_supported("0.0", sup)


# ------------------------------------------------------------------------------- points 2 and 23: a receipt
def _receipt(edit=None, delete=()) -> dict:
    v = vec("ci", 80)

    def e(c):
        for key in delete:
            c.pop(key, None)
        if edit:
            edit(c)

    return with_response(v, resign(v["input"]["response"]["body"], e))


def _discarded(out: dict, code: str | None) -> None:
    assert out["outcome"] == "discarded", out
    if code is None:
        assert "fault_report" not in out, out
    else:
        assert out["fault_report"]["code"] == code, out


def test_a_receipt_whose_claims_fail_the_receipt_schema_is_discarded():
    """Red if compute_ois_receipt (checkin.py) stops validating the claims against the receipt schema: a receipt without
    lease_until (held-back TV-CI-111) is `malformed`; one with no readable jti (TV-CI-112) is a bare discard."""
    assert run(_receipt())["outcome"] == "accepted"
    _discarded(run(_receipt(delete=("lease_until",))), "malformed")
    _discarded(run(_receipt(delete=("versions",))), "malformed")
    _discarded(run(_receipt(delete=("jti",))), None)
    _discarded(run(_receipt(lambda c: c.update(jti="not-a-uuid"), delete=("lease_until",))), None)


def test_a_receipt_naming_a_core_major_the_ois_does_not_support_is_malformed():
    """Red if compute_ois_receipt leaves out the core-major test (envelope.core_supported)."""
    _discarded(run(_receipt(lambda c: c.update(sb_ver={"core": "9.0"}))), "malformed")


def test_a_receipt_with_another_lease_end_or_other_operators_is_content_invalid():
    """Red if the content test of compute_ois_receipt is dropped, reads only one of the two, or comes before the request
    binding: a lease_until that is not the check-in's, one operator more, one fewer, none, or another, is `content-invalid`;
    the same operators in another order are accepted; a binding failure is still `request-mismatch`."""
    sent = jws.parse(vec("ci", 80)["input"]["request"]).claims
    ops = [dict(o) for o in sent["operators"]]  # whole entries, each with its freshness_s (SB-0564)
    assert run(_receipt(lambda c: c.update(operators=list(reversed(ops)), lease_until=sent["lease_until"])))["outcome"] == "accepted"
    for edit in (lambda c: c.update(lease_until=sent["lease_until"] + 1),
                 lambda c: c.update(operators=ops + [{"id": "urn:sb:test:operator-z"}]),
                 lambda c: c.update(operators=ops[:-1]),
                 lambda c: c.pop("operators"),
                 lambda c: c.update(operators=[{"id": "urn:sb:test:operator-z"}])):
        _discarded(run(_receipt(edit)), "content-invalid")
    _discarded(run(_receipt(lambda c: (c.update(operators=[]), c.update(iat=T + 31)))), "request-mismatch")


# ------------------------------------------------------------------------------- point 18: one view per request
def _client_with_newer(tmp_path: Path, what: str) -> dict:
    """TV-AQ-023 (client) with a flight outside the polygon cut, and the client holding a newer copy of `what`."""
    v = _client_by_polygon(CREDENTIAL_BY_POLYGON, [(1.0, 1.0), (3.7, 1.0)])
    if what == "statement":  # seq 8: it gives XAAA alone, so the flight at (3.7, 1.0) is out of the cut
        return _with_statement(v, _statement(tmp_path, XAAA_ONLY, seq=8))
    lists = list(v["context"]["lists"])
    name = {"client-list": "authority-a-clients-12.jws", "revocation-list": "authority-a-revocations-31.jws"}[what]
    text = (REPO / VREL / "fixtures/lists" / name).read_text(encoding="ascii").strip()
    path = _write(tmp_path, f"newer-{what}.jws", resign(text, lambda c: c.update(seq=c["seq"] + 1)))
    return with_context(v, lists=lists + [path])


def test_an_anomaly_that_a_newer_statement_explains_is_not_reported(tmp_path):
    """Red if compute_client stops passing the stale view to `finish` (client.py), or `finish` reports an anomaly of kind
    `area` while a newer copy is held: the client drops the flight, names the statement in `stale_view`, and sends no fault
    report. Held at the answer's own seq (7) the same anomaly is reported, with no `stale_view`."""
    out = run(_client_with_newer(tmp_path, "statement"))
    assert out["anomalies"] == [{"flight": out["anomalies"][0]["flight"], "reason": "area"}], out
    assert "fault_report" not in out, out
    assert out["stale_view"] == [{"issuer": AUTHORITY_A, "list": "authority-statement", "answer_seq": 7, "held_seq": 8}], out
    same = run(_with_statement(_client_by_polygon(CREDENTIAL_BY_POLYGON, [(1.0, 1.0), (3.7, 1.0)]), _statement(tmp_path, XAAA_ONLY)))
    assert same["fault_report"] == "content-invalid" and "stale_view" not in same, same


def test_a_newer_client_list_or_revocation_list_is_a_stale_view_too(tmp_path):
    """Red if stale_view reads the statement only: a client list at seq 13 and a revocation list at seq 32, held where
    the answer names 12 and 31, are each named in `stale_view`; the answer is otherwise correct and is accepted."""
    out = run(_client_with_newer(tmp_path, "client-list"))
    assert out["stale_view"] == [{"issuer": AUTHORITY_A, "list": "data-clients", "answer_seq": 12, "held_seq": 13}], out
    out = run(_client_with_newer(tmp_path, "revocation-list"))
    assert out["stale_view"] == [{"issuer": AUTHORITY_A, "list": "revocations", "answer_seq": 31, "held_seq": 32}], out


def test_an_anomaly_that_no_list_explains_is_still_reported_with_a_newer_list_held(tmp_path):
    """Red if a stale view silences every anomaly: a flight of an operator the receipt does not record (kind `operator`)
    and a payload failing its schema are reported whatever the client holds."""
    v = _client_with_newer(tmp_path, "statement")
    body = v["input"]["response"]["body"]
    wrong_operator = with_response(v, resign(body, lambda c: c["flights"][0]["position"].update(operator_id="urn:sb:test:operator-z")))
    out = run(wrong_operator)
    assert out["fault_report"] == "content-invalid" and "operator" in [a["reason"] for a in out["anomalies"]], out
    assert out["stale_view"]
    bad_payload = with_response(v, resign(body, lambda c: c["flights"][0]["position"].pop("timestamp")))
    out = run(bad_payload)
    assert out["fault_report"] == "content-invalid" and "payload" in [a["reason"] for a in out["anomalies"]], out


def test_an_identification_answer_has_no_anomaly_that_a_list_explains(tmp_path):
    """Red if the identification client passes a non-empty `explained` set to `finish`: its rerun reads no list, so an
    anomaly stays reported when a newer list is held; and the newer list is still named in `stale_view`."""
    v = vec("id", 34)
    text = (REPO / VREL / "fixtures/lists/authority-a-clients-12.jws").read_text(encoding="ascii").strip()
    path = _write(tmp_path, "newer-clients.jws", resign(text, lambda c: c.update(seq=13)))
    held_newer = with_context(v, lists=list(v["context"]["lists"]) + [path])
    plain = run(held_newer)
    assert plain["outcome"] == "accepted" and plain["stale_view"][0]["held_seq"] == 13, plain
    wrong = with_response(held_newer, resign(v["input"]["response"]["body"], lambda c: c["results"][0].update(
        credentials=["00000000-0000-4000-8000-000000000000"])))
    out = run(wrong)
    assert out["outcome"] == "accepted" and out["fault_report"] == "content-invalid" and out["stale_view"], out


# ------------------------------------------------------------------------------- point 33: usages
def _self_signed(tmp_ku=None, eku=None, ku_critical=True):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "usage test")])
    start = datetime.fromtimestamp(T - 3600, timezone.utc)
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(7)
         .not_valid_before(start).not_valid_after(start + timedelta(days=2))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier("urn:sb:test:usage")]), critical=False))
    if tmp_ku is not None:
        b = b.add_extension(tmp_ku, critical=ku_critical)
    if eku is not None:
        b = b.add_extension(eku, critical=False)
    return b.sign(key, hashes.SHA256())


def _ku(**flags):
    names = ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment", "key_agreement",
             "key_cert_sign", "crl_sign", "encipher_only", "decipher_only")
    return x509.KeyUsage(**{n: flags.get(n, False) for n in names})


def test_a_signing_certificate_with_no_key_usage_or_no_extended_key_usage_fails():
    """Red if certcheck._usage_ok treats a missing keyUsage or a missing extendedKeyUsage as passing: only a certificate
    that carries digitalSignature alone and the message-signing EKU alone passes (built in the test: no world.json change)."""
    eku_oid = WORLD["pki"]["message_signing_eku"]
    eku = x509.ExtendedKeyUsage([x509.ObjectIdentifier(eku_oid)])
    good = _self_signed(_ku(digital_signature=True), eku)
    assert certcheck._usage_ok(good, eku_oid)
    assert not certcheck._usage_ok(_self_signed(None, eku), eku_oid)  # no keyUsage
    assert not certcheck._usage_ok(_self_signed(_ku(digital_signature=True), None), eku_oid)  # no extendedKeyUsage
    assert not certcheck._usage_ok(_self_signed(None, None), eku_oid)
    assert not certcheck._usage_ok(_self_signed(_ku(digital_signature=True, key_agreement=True), eku), eku_oid)
    assert not certcheck._usage_ok(_self_signed(_ku(digital_signature=True), x509.ExtendedKeyUsage(
        [x509.ObjectIdentifier(eku_oid), x509.ObjectIdentifier("1.3.6.1.5.5.7.3.2")])), eku_oid)
    # Through the whole check, as a trust anchor of its own: the verdict is `usage`, and the good one passes.
    der = [__import__("base64").b64encode(c.public_bytes(__import__("cryptography").hazmat.primitives.serialization.Encoding.DER)).decode()
           for c in (good,)]
    args = dict(participant="urn:sb:test:usage", named_cas=None, min_level=None, eku_oid=eku_oid, levels=WORLD["pki"]["levels"])
    assert certcheck.check_certificate(der, T, [good], {}, **args).ok
    no_ku = _self_signed(None, eku)
    der_no = [__import__("base64").b64encode(no_ku.public_bytes(__import__("cryptography").hazmat.primitives.serialization.Encoding.DER)).decode()]
    assert certcheck.check_certificate(der_no, T, [no_ku], {}, **args).reason == "usage"


# ------------------------------------------------------------------------------- points 34 and 32: CRLs
def _crl(issuer: str, serials: list[int], *, next_update_s: int = 86_400 * 7, number: int = 900) -> x509.CertificateRevocationList:
    ca = BUILT.identities[issuer]
    now = datetime.fromtimestamp(T, timezone.utc)
    b = (x509.CertificateRevocationListBuilder().issuer_name(ca.cert.subject).last_update(now - timedelta(days=10))
         .next_update(now + timedelta(seconds=next_update_s)).add_extension(x509.CRLNumber(number), critical=False))
    for s in serials:
        b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(s).revocation_date(now - timedelta(days=1)).build())
    return b.sign(ca.key, hashes.SHA256())


def _without(crls: list, issuer) -> list:
    return [c for c in crls if c.issuer != issuer]


def _check(name: str, crls: list) -> certcheck.CertResult:
    ident = BUILT.identities[name]
    anchors, _ = anchors_and_crls(BUILT)
    return certcheck.check_certificate(ident.x5c, T, anchors, crls, participant=ident.participant, named_cas=None,
                                       min_level=None, eku_oid=WORLD["pki"]["message_signing_eku"], levels=WORLD["pki"]["levels"])


def test_a_ca_for_which_no_crl_is_held_refuses_what_it_issued():
    """Red if certcheck.check_certificate lets a path pass when the CRL of one of its CAs is missing (or its signature
    is not the CA's): the verdict is `crl-missing` for each CA of the path in turn; the full set passes."""
    _, crls = anchors_and_crls(BUILT)
    assert _check("client-v", crls).ok
    ca_name = BUILT.identities["state-a-ca"].cert.subject
    root_name = BUILT.identities["root-ca"].cert.subject
    for missing in (ca_name, root_name):
        assert _check("client-v", _without(crls, missing)).reason == "crl-missing", missing


def test_revoked_is_the_verdict_when_any_certificate_of_the_path_is_revoked():
    """Red if only the signer's own certificate decides `revoked`: the issuing CA listed on the root's CRL, the signer on
    its CA's CRL, and either of them while another CRL of the path is missing or stale, are all `revoked`."""
    _, crls = anchors_and_crls(BUILT)
    ca, leaf = BUILT.identities["state-a-ca"], BUILT.identities["client-v"]
    root_name, ca_name = ca.cert.issuer, ca.cert.subject
    revoked_ca = [*_without(crls, root_name), _crl("root-ca", [ca.cert.serial_number])]
    result = _check("client-v", revoked_ca)
    assert result.reason == "revoked" and [r["serial"] for r in result.revoked] == [ca.cert.serial_number], result
    revoked_leaf = [*_without(crls, ca_name), _crl("state-a-ca", [leaf.cert.serial_number])]
    assert _check("client-v", revoked_leaf).reason == "revoked"
    # The CA is revoked and the CA's own CRL is missing: still `revoked`, not `crl-missing`.
    assert _check("client-v", _without(revoked_ca, ca_name)).reason == "revoked"
    # The signer is revoked and the root's CRL is stale: still `revoked`, not `crl-stale`.
    stale = _crl("root-ca", [], next_update_s=-3 * 86_400)
    assert _check("client-v", [*_without(revoked_leaf, root_name), stale]).reason == "revoked"
    assert _check("client-v", [*_without(crls, root_name), stale]).reason == "crl-stale"


# ------------------------------------------------------------------------------- point 28: a check-out
def test_a_check_out_is_judged_on_certificate_and_signature_with_no_level():
    """Red if a check-out is held to the minimum level of a list (TV-CI-022's list sets one OIS X does not reach), or the
    check-out of a sender whose signature fails is accepted. The same list still refuses a check-in."""
    level = vec("ci", 22)
    assert level["expected"]["outcome"] == "refused" and level["expected"]["step"] == 3
    out = run(with_body(level, vec("ci", 67)["input"]["body"]))
    assert out["outcome"] == "accepted" and out["check_out"] is True, out
    check_out = vec("ci", 67)["input"]["body"]
    parsed = jws.parse(check_out)
    forged = ".".join([check_out.split(".")[0], check_out.split(".")[1], jws.b64url(b"\x01" * 64)])
    out = run(with_body(level, forged))
    assert parsed and (out["code"], out["step"]) == ("unauthenticated", 4), out


def test_a_check_out_gets_its_receipt_when_the_client_holds_no_check_in_and_no_list_names_it():
    """Red if the check-out still looks for a list that names the client (listings_of) before its certificate: with no
    list at all it is accepted, and a certificate that fails is still refused at step 3."""
    v = vec("ci", 67)
    assert run(with_context(v, lists=[]))["outcome"] == "accepted"
    assert run(with_context(v, lists=[], check_ins_held=[]))["outcome"] == "accepted"
    foreign = resign(v["input"]["body"], signer="ois-y", edit=lambda c: c.update(iss="urn:sb:test:ois-y"))
    assert run(with_body(with_context(v, lists=[]), foreign))["outcome"] == "accepted"  # certificate alone: any valid one


# ------------------------------------------------------------------------------- point 10: superseded areas
def _plan_with(tmp_path: Path, state: str, time_end: str | None = None) -> dict:
    v = vec("ci", 92)
    fleet = json.loads((REPO / VREL / v["context"]["fleet"]).read_text(encoding="utf-8"))
    area = fleet["cooperative_zones"][0]["zone"]
    area["state"] = state
    if state == "superseded":
        area["superseded_at"] = "2026-11-02T13:00:00Z"
    if time_end:
        area["volume"]["time_end"] = time_end
    path = _write(tmp_path, f"fleet-{state}.json", json.dumps(fleet))
    return with_context(v, fleet=path)


def test_a_superseded_area_keeps_its_ois_checked_in_until_its_end_time(tmp_path):
    """Red if compute_ois_plan (checkin.py) drops a superseded area (or a current one) before its end time, or keeps one
    after it: a current and a superseded area owe the check-in, and neither does once its end time has passed. A client
    already checked in is then checked out."""
    for state in ("current", "superseded"):
        out = run(_plan_with(tmp_path, state))
        assert [c["client"] for c in out["check_ins"]] == ["urn:sb:test:client-w"], (state, out)
        over = run(with_context(_plan_with(tmp_path, state, "2026-11-02T13:00:00Z"), checked_in=["urn:sb:test:client-w"]))
        assert over["check_ins"] == [] and over["check_outs"] == ["urn:sb:test:client-w"], (state, over)


# ------------------------------------------------------------------------------- points 19 and 20: lists
def _new_copy(held_name: str, edit, *, lists=None, held_copies=None, base: int = 12) -> dict:
    v = vec("list", base)
    text = (REPO / VREL / "fixtures/lists" / held_name).read_text(encoding="ascii").strip() if "/" not in held_name else (
        REPO / VREL / held_name).read_text(encoding="ascii").strip()
    v = with_body(v, resign(text, edit))
    ctx = {"held_copies": held_copies if held_copies is not None else []}
    if lists is not None:
        ctx["lists"] = lists
    return with_context(v, **ctx)


def test_a_new_copy_with_the_seq_of_the_held_copy_and_other_content_is_discarded_and_flagged():
    """Red if compute_list (lists.py) does not flag a clash, or flags a copy identical to the held one: the held seq-31
    copy is kept either way, and only the one whose content differs carries an `alert`."""
    held = [{"list": "fixtures/lists/authority-a-revocations-31.jws", "fetched_at": 1793624400}]
    clash = run(_new_copy("authority-a-revocations-31.jws", lambda c: c.update(jtis=c["jtis"] + [str(uuid.uuid4())]), held_copies=held))
    assert clash["outcome"] == "kept" and clash["reason"] == "sequence" and clash["held"]["seq"] == 31, clash
    assert clash["alert"]["code"] == "seq-conflict" and clash["alert"]["seq"] == 31, clash
    same = run(_new_copy("authority-a-revocations-31.jws", lambda c: None, held_copies=held))
    assert same["outcome"] == "kept" and same["reason"] == "sequence" and "alert" not in same, same
    lower = run(_new_copy("authority-a-revocations-31.jws", lambda c: c.update(seq=30), held_copies=held))
    assert lower["reason"] == "sequence" and "alert" not in lower, lower


def test_one_copy_per_issuer_and_kind_wherever_it_was_fetched():
    """Red if compute_list compares a new copy only with `held_copies`: the copy held among the context's `lists` bars a
    new copy that is not higher (and flags one with the same seq and other content), and a higher one is used."""
    lists = ["fixtures/lists/authority-a-clients-12.jws", "fixtures/lists/authority-a-revocations-31.jws"]
    out = run(_new_copy("authority-a-revocations-31.jws", lambda c: c.update(jtis=c["jtis"] + [str(uuid.uuid4())]), lists=lists))
    assert out["outcome"] == "kept" and out["reason"] == "sequence" and out["alert"]["code"] == "seq-conflict", out
    assert run(_new_copy("authority-a-revocations-31.jws", lambda c: c.update(seq=30), lists=lists))["reason"] == "sequence"
    assert run(_new_copy("authority-a-revocations-31.jws", lambda c: c.update(seq=32), lists=lists))["outcome"] == "used"


def test_a_held_copy_whose_signer_is_revoked_counts_as_absent_but_its_seq_bars():
    """Red if load_held (lists.py) forgets the copy whose signer is revoked (Held.barred): TV-LIST-017's copy, held among
    the lists, is absent (no `kept`), and a new copy at its seq 31 or below is discarded, one at 32 is used."""
    derived = "fixtures/derived/list/revocations-31-compromised-key.jws"
    lists = ["fixtures/lists/authority-a-clients-12.jws", derived]
    for seq in (31, 30):
        out = run(_new_copy("fixtures/lists/authority-a-revocations-31.jws", lambda c, s=seq: c.update(seq=s), lists=lists, base=17))
        assert out["outcome"] == "absent" and out["reason"] == "signer-revoked", (seq, out)
    assert run(_new_copy("fixtures/lists/authority-a-revocations-31.jws", lambda c: c.update(seq=32), lists=lists, base=17))["outcome"] == "used"
    # Absent from what the receiver holds: a request is judged as if the list were not there.
    held = _held.load(_new_copy("fixtures/lists/authority-a-revocations-31.jws", lambda c: None, lists=lists, base=17), REPO)
    assert held.revocation_list(AUTHORITY_A) is None and [c["seq"] for c in held.barred] == [31]


# ------------------------------------------------------------------------------- point 17: no anchors for a state
def test_a_check_in_from_an_id_whose_assigner_has_no_configured_state_leaves_an_alert():
    """Red if compute_client_check_in drops the alert when the sender's ID names an assigner with no configured state
    (Held.unconfigured_assigner), or raises it for `test` or a configured one (`xa`): the refusal is the unsigned 401 either
    way, and only the unknown assigner carries `alert`."""
    v = vec("ci", 1)

    def sender(assigner):
        return with_body(v, resign(v["input"]["body"], lambda c: c.update(iss=f"urn:sb:{assigner}:ois-q")))

    out = run(sender("zz"))
    refused_out = (out["outcome"], out["code"], out["status"], out["step"], out["signed"])
    assert refused_out == ("refused", "unauthenticated", 401, 3, False), out
    assert out["alert"] == {"code": "zz", "unverified": True}, out
    for assigner in ("xa", "test"):
        assert "alert" not in run(sender(assigner)), assigner
    assert "alert" not in run(v)


def test_unconfigured_assigner_reads_the_third_field():
    """Red if Held.unconfigured_assigner returns `test`, a configured state's code, or anything for an ID that is not
    urn:sb:<assigner>:<name>."""
    h = _held.load(vec("ci", 1), REPO)
    assert h.unconfigured_assigner("urn:sb:zz:ois-q") == "zz"
    assert h.unconfigured_assigner("urn:sb:test:ois-q") is None and h.unconfigured_assigner("urn:sb:xa:ois-q") is None
    assert h.unconfigured_assigner("not-an-id") is None and h.unconfigured_assigner("urn:sb:zz") is None
