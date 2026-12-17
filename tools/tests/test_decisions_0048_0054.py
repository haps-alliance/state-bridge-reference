"""The verifier as decisions 0048 to 0054 settle it (decision 0053's cap, 0048's refusal order, 0049's answer checks, 0050's
list and check-in details, 0051's area and identification details, 0052's versions, 0054's trust anchors by state).

Each test builds its vector in memory from an existing one: a body re-signed with the test PKI, or a context edited. No file
is written. The docstring of each test names the mutation that must turn it red.
"""
from __future__ import annotations

import copy
import json

import pytest

from conftest import REPO
from protocol_helpers import VREL, WORLD
from sbtools import certcheck, constants, jws, pki as pkimod
from sbtools.verifier import compute, envelope, held as _held

BUILT = pkimod.build(WORLD["pki"])
T = WORLD["time"]
SUITES = REPO / VREL / "suites"
BY_THUMB = {i.thumbprint: name for name, i in BUILT.identities.items()}


def vec(suite: str, n: int) -> dict:
    return json.loads((SUITES / suite / f"TV-{suite.upper()}-{n:03d}.json").read_text(encoding="utf-8"))


def run(v: dict) -> dict:
    return compute(v, REPO)


def resign(compact: str, edit=None, header_edit=None, signer: str | None = None) -> str:
    """The compact JWS again, its claims and its header edited, signed by `signer` (default: its own signer)."""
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


def with_response(v: dict, body: str, **response) -> dict:
    v = copy.deepcopy(v)
    v["input"]["response"] = {**v["input"]["response"], "body": body, **response}
    return v


def with_context(v: dict, **ctx) -> dict:
    v = copy.deepcopy(v)
    v["context"].update(ctx)
    return v


def refused(out: dict, code: str, status: int, gate_or_step: int, signed: bool = False) -> None:
    assert out["outcome"] == "refused" and out["code"] == code and out["status"] == status, out
    assert out.get("gate", out.get("step")) == gate_or_step and out["signed"] is signed, out


def drop(key: str):
    return lambda header: header.pop(key)


# ---------------------------------------------------------------------------------------------- 0053: the query cap
def test_p48_is_in_the_constants():
    """Red if P-48 is left out of constants.py, or put at another value than 2,048 kB (decision 0062)."""
    assert constants.PARAMETERS["P-48"] == (2048, "kB") and constants.PARAMETERS["P-23"] == (256, "kB")


def test_a_query_is_capped_at_p48_not_p23():
    """Red if MAX_QUERY_BODY is put back to 256_000 or the area query's gate 1 reads MAX_BODY: the 512,001-byte
    body is then refused for size."""
    base = vec("aq", 1)
    for n, too_large in ((256_001, False), (512_001, False), (2_048_000, False), (2_048_001, True)):
        out = run(with_body(base, "x" * n))
        if too_large:
            refused(out, "request-too-large", 413, 1)
        else:
            refused(out, "malformed", 400, 2)  # past gate 1: it is not a JWS


def test_an_identification_query_is_capped_at_p48():
    """Red if the identification query's gate 1 reads MAX_BODY in place of MAX_QUERY_BODY."""
    base = vec("id", 1)
    refused(run(with_body(base, "x" * 512_001)), "malformed", 400, 2)
    refused(run(with_body(base, "x" * 2_048_001)), "request-too-large", 413, 1)


def test_a_check_in_and_a_fault_report_stay_at_p23():
    """Red if MAX_BODY is raised to 2_048_000, or a query's cap is applied to a check-in or a fault report."""
    refused(run(with_body(vec("ci", 1), "x" * 256_001)), "request-too-large", 413, 1)
    refused(run(with_body(vec("ci", 1), "x" * 256_000)), "malformed", 400, 2)
    refused(run(with_body(vec("err", 15), "x" * 256_001)), "request-too-large", 413, 1)


# ------------------------------------------------------------------- 0048 points 1 to 4: format before meaning
def test_header_certificate_members_are_format():
    """Red if a missing or badly encoded x5c or x5t#S256 is refused at gate 4 (or accepted) in place of gate 2."""
    q = vec("aq", 1)["input"]["body"]
    for header_edit in (drop("x5c"), drop("x5t#S256"), lambda h: h.update({"x5t#S256": "not-a-thumbprint"}),
                        lambda h: h.update({"x5c": ["***"]})):
        refused(run(with_body(vec("aq", 1), resign(q, header_edit=header_edit))), "malformed", 400, 2)
    refused(run(with_body(vec("ci", 1), resign(vec("ci", 1)["input"]["body"], header_edit=drop("x5c")))), "malformed", 400, 2)


def test_a_well_formed_thumbprint_that_does_not_match_stays_a_certificate_failure():
    """Red if a thumbprint that is well formed but not the first certificate's is refused as malformed at gate 2."""
    other = BUILT.identities["client-w"].thumbprint
    q = resign(vec("aq", 1)["input"]["body"], header_edit=lambda h: h.update({"x5t#S256": other}))
    refused(run(with_body(vec("aq", 1), q)), "unauthenticated", 401, 4)


@pytest.mark.parametrize("suite,n,breaks", [("aq", 1, "query"), ("id", 1, "query"), ("ci", 1, "contacts"), ("err", 15, "message")])
def test_sb_ver_is_read_before_the_rest_of_the_claims(suite, n, breaks):
    """Red if the message schema is judged before sb_ver: a major the receiver does not support must be refused
    `unsupported-version` though the claims also fail their schema; and a sb_ver that fails its own schema is malformed."""
    v = vec(suite, n)
    body = v["input"]["body"]
    step = "step" if suite == "ci" else "gate"
    where = 2

    def edited(sb_ver, broken=False):
        def edit(c):
            c["sb_ver"] = sb_ver
            if broken:
                del c[breaks]
        return with_body(v, resign(body, edit))

    out = run(edited({"core": "1.0"}, broken=True))
    assert out["code"] == "unsupported-version" and out["status"] == 400 and out[step] == where and out["signed"] is False, out
    for bad in ("0.0", {"core": 5}, {"core": "x"}, {}):
        out = run(edited(bad))
        assert out["code"] == "malformed" and out[step] == where, (bad, out)
    assert run(edited({"core": "0.0"}, broken=True))["code"] == "malformed"
    # A newer minor of the supported major is read (decision 0052).
    assert run(edited({"core": "0.7"})).get("code") != "unsupported-version"


def test_version_status_with_schemas():
    """Red if version_status stops reading sb_ver against its schema when given one."""
    from sbtools.schemas import Schemas
    s = Schemas(REPO)
    assert envelope.version_status({"core": 5}, [{"core": "0.0"}], s) == "malformed"
    assert envelope.version_status({"core": "2.0"}, [{"core": "0.0"}], s) == "unsupported-version"
    assert envelope.version_status({"core": "0.9"}, [{"core": "0.0"}], s) is None


def _query_with_authorization(index: int, edit=None, header_edit=None) -> dict:
    v = vec("aq", 1)

    def edit_claims(c):
        c["authorizations"][index] = resign(c["authorizations"][index], edit, header_edit)

    return with_body(v, resign(v["input"]["body"], edit_claims))


def _reason(out: dict, index: int) -> str:
    rows = out["rejected"] if out["outcome"] == "refused" else [w for w in out["warnings"] if w["code"] == "credential-rejected"]
    return next(r["reason"] for r in rows if r["index"] == index)


def test_authorization_purpose_is_read_after_the_sb_ver_format():
    """Red if an authorization with no purpose is `malformed` (the old reading) in place of `wrong-purpose`, or if
    another purpose is."""
    def no_purpose(c):
        del c["purpose"]

    assert _reason(run(_query_with_authorization(0, no_purpose)), 0) == "wrong-purpose"
    assert _reason(run(_query_with_authorization(0, lambda c: c.update(purpose="other"))), 0) == "wrong-purpose"
    # Purpose before the rest of the schema; an sb_ver that fails its schema comes before it (decision 0055, point 3).
    assert _reason(run(_query_with_authorization(0, lambda c: (c.pop("purpose"), c.pop("scopes")))), 0) == "wrong-purpose"
    assert _reason(run(_query_with_authorization(0, lambda c: (c.pop("purpose"), c.update(sb_ver="0.0")))), 0) == "malformed"


def test_authorization_sb_ver_that_fails_its_schema_is_malformed_and_a_valid_one_is_never_judged():
    """Red if a string sb_ver on an authorization is not `malformed`, or if a well-formed sb_ver naming another major
    gets an authorization refused (SB-0310)."""
    assert _reason(run(_query_with_authorization(0, lambda c: c.update(sb_ver="0.0"))), 0) == "malformed"
    assert _reason(run(_query_with_authorization(0, lambda c: c.update(sb_ver={"core": 7}))), 0) == "malformed"
    out = run(_query_with_authorization(0, lambda c: c.update(sb_ver={"core": "9.9"})))
    assert out["outcome"] == "accepted" and out["warnings"] == [], out


# --------------------------------------------------------------------------- 0049: answers, receipts, signed errors
def _answer(extra=None, **kw) -> dict:
    return vec("aq", 23)


def _discard(out: dict, code: str | None) -> None:
    assert out["outcome"] == "discarded", out
    if code is None:
        assert "fault_report" not in out, out  # nothing to name: logged only
    else:
        assert out["fault_report"] == code, out


def test_an_answer_that_is_not_the_message_expected_is_malformed():
    """Red if a forbidden header member, a wrong typ, a wrong status or content type, or claims failing the answer's
    schema give `signature-invalid` (or are accepted) in place of the fault code `malformed`."""
    v = vec("aq", 23)
    body = v["input"]["response"]["body"]
    assert run(v) == {"outcome": "accepted", "anomalies": []}
    for member, value in (("crit", ["exp"]), ("b64", False), ("jku", "https://x.test"), ("jwk", {}), ("x5u", "https://x.test")):
        _discard(run(with_response(v, resign(body, header_edit=lambda h, m=member, x=value: h.update({m: x})))), "malformed")
    _discard(run(with_response(v, resign(body, header_edit=lambda h: h.update(typ="sb-id-response+jwt")))), "malformed")
    _discard(run(with_response(v, resign(body, header_edit=drop("x5c")))), "malformed")
    _discard(run(with_response(v, resign(body, header_edit=lambda h: h.update({"x5t#S256": "bad"})))), "malformed")
    _discard(run(with_response(v, body, status=500)), "malformed")
    _discard(run(with_response(v, body, content_type="application/json")), "malformed")
    _discard(run(with_response(v, resign(body, lambda c: c.pop("area_applied")))), "malformed")
    _discard(run(with_response(v, resign(body, lambda c: c.update(accepted=[])))), "malformed")  # minItems 1


def test_an_answer_whose_jti_cannot_be_read_is_logged_not_reported():
    """Red if a discarded answer with no readable jti produces a fault report: it must carry no `fault_report`."""
    v = vec("aq", 23)
    body = v["input"]["response"]["body"]
    _discard(run(with_response(v, resign(body, lambda c: c.pop("jti"), header_edit=lambda h: h.update(crit=["exp"])))), None)
    _discard(run(with_response(v, resign(body, lambda c: c.update(jti="not-a-uuid")))), None)
    _discard(run(with_response(v, "not a jws")), None)
    _discard(run(with_response(v, resign(body, lambda c: c.pop("jti")))), None)


def test_a_payload_failing_its_own_schema_is_still_an_anomaly_not_a_discard():
    """Red if the claims schema is applied to the payloads too: TV-AQ-100 must stay an anomaly, not `malformed`."""
    out = run(vec("aq", 100))
    assert out["outcome"] == "accepted" and out["anomalies"][0]["reason"] == "payload", out


def test_an_identification_answer_is_read_as_such():
    """Red if the identification client skips the format checks of an answer: a wrong typ, a forbidden member or claims
    failing the id-response schema must give `malformed`; a jti that cannot be read, no report."""
    v = vec("id", 34)
    body = v["input"]["response"]["body"]
    assert run(v) == {"outcome": "accepted", "anomalies": []}
    _discard(run(with_response(v, resign(body, header_edit=lambda h: h.update(typ="sb-area-response+jwt")))), "malformed")
    _discard(run(with_response(v, resign(body, header_edit=lambda h: h.update(jwk={})))), "malformed")
    _discard(run(with_response(v, resign(body, lambda c: c.pop("results")))), "malformed")
    _discard(run(with_response(v, resign(body, lambda c: c.pop("jti"), lambda h: h.update(crit=["exp"])))), None)


def _rebind(v: dict, request_edit=None, response_edit=None, **response) -> dict:
    """The vector with its request edited and re-signed, and its answer bound to the new request and re-signed."""
    import hashlib
    request = resign(v["input"]["request"], request_edit)
    sha = jws.b64url(hashlib.sha256(request.encode("ascii")).digest())

    def edit(c):
        c["request"]["sha256"] = sha
        if response_edit:
            response_edit(c)

    out = copy.deepcopy(v)
    out["input"]["request"] = request
    out["input"]["response"] = {**v["input"]["response"], "body": resign(v["input"]["response"]["body"], edit), **response}
    return out


def test_signed_error_is_checked_like_an_answer_and_a_bad_one_is_not_reported():
    """Red if a signed error is accepted without its audience, time, signer or endpoint checked, or if a failing one
    produces a fault report (it must be discarded with none)."""
    v = vec("aq", 107)
    body = v["input"]["response"]["body"]
    assert run(v) == {"outcome": "accepted", "code": "scope-not-granted", "class": "stop"}
    ois_y = "urn:sb:test:ois-y"
    for bad in (
        with_response(v, resign(body, lambda c: c.update(aud="urn:sb:test:client-w"))),
        with_response(v, resign(body, lambda c: c.update(iat=T + 31))),
        with_response(v, resign(body, lambda c: c.update(iat=T - 31))),
        with_response(v, resign(body, lambda c: c.update(iss=ois_y), signer="ois-y")),
        with_response(v, resign(body, lambda c: c["request"].update(sha256="A" * 43))),
        with_response(v, resign(body, lambda c: c.pop("problem"))),
        with_response(v, resign(body, header_edit=lambda h: h.update(crit=["exp"]))),
        {**v, "input": {**v["input"], "answered_from": "https://elsewhere.example.test"}},
    ):
        _discard(run(bad), None)
    # Inside the window it still counts.
    assert run(with_response(v, resign(body, lambda c: c.update(iat=T + 30))))["outcome"] == "accepted"


def test_an_ois_checks_a_receipts_time_and_reports_request_mismatch():
    """Red if the OIS stops checking the receipt's iat: a receipt 31 s from its clock must be discarded
    `request-mismatch`; 30 s is still accepted."""
    v = vec("ci", 80)
    body = v["input"]["response"]["body"]
    assert run(v)["outcome"] == "accepted"
    for iat in (T + 30, T - 30):
        assert run(with_response(v, resign(body, lambda c, i=iat: c.update(iat=i))))["outcome"] == "accepted"
    for iat in (T + 31, T - 31):
        out = run(with_response(v, resign(body, lambda c, i=iat: c.update(iat=i))))
        assert out["outcome"] == "discarded" and out["fault_report"]["code"] == "request-mismatch", out


def _signed_error_for_receipt(v: dict, edit=None, signer="client-v") -> dict:
    receipt = jws.parse(v["input"]["response"]["body"])
    claims = copy.deepcopy(receipt.claims)
    claims.pop("lease_until"), claims.pop("operators"), claims.pop("versions")
    claims["problem"] = {"type": "urn:sb:problem:malformed", "status": 400}
    if edit:
        edit(claims)
    body = jws.sign(BUILT.header(signer, "sb-problem+jwt"), claims, BUILT.identities[signer].key)
    return with_response(v, body)


def test_an_ois_checks_a_signed_error_like_a_receipt_and_reports_nothing_about_it():
    """Red if a signed error received in place of a receipt is discarded as `signature-invalid` with a fault report,
    or accepted with its binding, signer, audience or time unchecked."""
    v = vec("ci", 80)
    assert run(_signed_error_for_receipt(v)) == {"outcome": "accepted", "code": "malformed"}
    for edit in (lambda c: c["request"].update(jti=jws.b64url(b"x" * 12)), lambda c: c["request"].update(sha256="A" * 43),
                 lambda c: c.update(aud="urn:sb:test:ois-y"), lambda c: c.update(iat=T + 31)):
        out = run(_signed_error_for_receipt(v, edit))
        assert out == {"outcome": "discarded"}, out
    assert run(_signed_error_for_receipt(v, signer="client-w"))["outcome"] == "discarded"


def test_a_signed_check_in_refusal_relies_on_statements_only_when_compliance_was_checked():
    """Red if the authority statements are listed for every list that names the client (the old reading) in place of
    only where a compliance certificate was checked."""
    assert run(vec("ci", 29))["relied_on"]["authority_statements"] == []
    assert run(vec("ci", 36))["relied_on"]["authority_statements"] == []
    assert run(vec("err", 23))["relied_on"]["authority_statements"] == [{"issuer": "urn:sb:test:authority-a", "seq": 7}]


def test_a_data_client_takes_a_fault_report_only_from_an_ois_it_holds_a_check_in_from():
    """Red if the data client's gate 3 is removed: a fault report from an OIS the client holds no check-in from must be
    refused 401 `unauthenticated`."""
    v = vec("err", 16)
    assert run(v)["outcome"] == "accepted"  # a context that says nothing of its check-ins sets no limit
    ois = "urn:sb:test:ois-x"
    assert run(with_context(v, check_ins_held=[{"ois": ois, "endpoints": ["https://ois-x.example.test"]}]))["outcome"] == "accepted"
    refused(run(with_context(v, check_ins_held=[])), "unauthenticated", 401, 3)
    refused(run(with_context(v, check_ins_held=[{"ois": "urn:sb:test:ois-y", "endpoints": ["https://y.example.test"]}])),
            "unauthenticated", 401, 3)


def test_a_fault_report_may_carry_malformed():
    """Red if `malformed` is refused as a fault-report code (decision 0064: a code is checked by its form; a form that is not one,
    here upper case with a space, is refused at gate 2)."""
    v = vec("err", 15)
    out = run(with_body(v, resign(v["input"]["body"], lambda c: c.update(code="malformed"))))
    assert out["outcome"] == "accepted", out
    refused(run(with_body(v, resign(v["input"]["body"], lambda c: c.update(code="Not A Code")))), "malformed", 400, 2)


def test_a_second_fault_report_inside_a_minute_is_refused_after_the_signature():
    """Red if the per-sender rate (P-41) is judged before the signature validates: a bad signature must be refused at
    gate 5 even from a sender inside its minute, and a good one 429 at gate 6, unsigned."""
    v = with_context(vec("err", 15), last_fault_report={"urn:sb:test:client-v": T - 59})
    out = run(v)
    refused(out, "rate-limited", 429, 6)
    bad = copy.deepcopy(v)
    bad["input"]["body"] = bad["input"]["body"][:-4] + ("AAAA" if not bad["input"]["body"].endswith("AAAA") else "BBBB")
    refused(run(bad), "unauthenticated", 401, 5)


# ------------------------------------------------------------------------------------------------ 0050 and 0052
def test_endpoints_seen_are_those_of_every_check_in_held():
    """Red if only the latest check-in's endpoints count as seen: an endpoint named in an earlier check-in owes no
    `endpoints-changed` report."""
    v = vec("ci", 75)
    held = [{"ois": "urn:sb:test:ois-x", "endpoints": ["https://ois-x-new.example.test"], "last_used": None},
            {"ois": "urn:sb:test:ois-x", "endpoints": ["https://ois-x.example.test", "https://ois-x-backup.example.test"], "last_used": None}]
    assert run(with_context(v, check_ins_held=held))["fault_reports"] == []


def test_the_report_goes_to_the_endpoint_last_used_with_success_else_the_first_of_the_latest():
    """Red if only the latest check-in's `last_used` is read: an earlier check-in's successful endpoint must be used
    when the latest has none, and the first endpoint of the latest check-in when none was used at all."""
    v = vec("ci", 75)
    older = {"ois": "urn:sb:test:ois-x", "endpoints": ["https://ois-x.example.test", "https://ois-x-backup.example.test"],
             "last_used": "https://ois-x-backup.example.test"}
    latest = {"ois": "urn:sb:test:ois-x", "endpoints": ["https://ois-x.example.test"], "last_used": None}
    out = run(with_context(v, check_ins_held=[older, latest]))
    assert [r["to"] for r in out["fault_reports"]] == ["https://ois-x-backup.example.test/statebridge/v0/fault-reports"]
    out = run(with_context(v, check_ins_held=[{**older, "last_used": None}, latest]))
    assert [r["to"] for r in out["fault_reports"]] == ["https://ois-x.example.test/statebridge/v0/fault-reports"]


def _manifest(sunset, status=None):
    entry = {"core": "0.0", "status": status or "preferred"}
    if sunset is not None:
        entry["sunset"] = sunset
    return [{"core": "1.0", "status": "preferred"}, entry]


def test_a_sunset_is_past_when_it_is_at_or_before_the_clock():
    """Red if `<=` becomes `<` in the sunset test of step 7, or if only a `deprecated` status can be past its sunset."""
    v = vec("ci", 72)
    for status in ("deprecated", "preferred"):
        out = run(with_context(v, manifest=_manifest(T, status)))
        refused(out, "unsupported-version", 400, 7, signed=True)
        assert out["versions"] == _manifest(T, status)
        assert run(with_context(v, manifest=_manifest(T + 1, status)))["outcome"] == "accepted"
        assert run(with_context(v, manifest=_manifest(T - 1, status)))["outcome"] == "refused"


def test_the_step_7_version_refusal_is_always_signed():
    """Red if the step-7 unsupported-version refusal becomes unsigned, whether no version is shared (TV-CI-074) or the
    shared ones are past their sunset (TV-CI-072)."""
    for n in (74, 72):
        out = run(vec("ci", n))
        refused(out, "unsupported-version", 400, 7, signed=True)
        assert "relied_on" in out and out["versions"] == vec("ci", n)["context"]["manifest"]


def test_support_is_by_core_major():
    """Red if a minor newer or older than the receiver's own is refused: 0.1 and 0.0 work together."""
    assert envelope.supported({"core": "0.1"}, [{"core": "0.0"}]) and envelope.supported({"core": "0.0"}, [{"core": "0.9"}])
    assert not envelope.supported({"core": "1.0"}, [{"core": "0.0"}])


def _list_vector(n: int, edit, **ctx) -> dict:
    v = vec("list", n)
    v = with_body(v, resign(v["input"]["body"], edit)) if "body" in v["input"] else v
    v["input"]["body"] = v["input"]["body"]
    return with_context(v, **ctx) if ctx else v


def test_a_new_copy_needs_a_higher_seq_than_a_held_copy_that_no_longer_counts():
    """Red if the sequence check is made only against copies that still count: the held copy of TV-LIST-016 has an
    expired signer, and a new copy of its own seq 31 must still not be used."""
    for seq in (31, 30):
        out = run(_list_vector(16, lambda c, s=seq: c.update(seq=s)))
        assert out["outcome"] == "absent", (seq, out)
    assert run(vec("list", 16))["outcome"] == "used"


def test_a_new_copy_already_past_its_expiry_is_discarded_and_the_held_copy_kept():
    """Red if an expired new copy is used, or replaces the held one."""
    out = run(_list_vector(12, lambda c: c.update(exp=T - 31)))
    assert out == {"outcome": "kept", "reason": "expired", "held": {"issuer": "urn:sb:test:authority-a", "list": "revocations", "seq": 31}}
    assert run(_list_vector(12, lambda c: c.update(exp=T - 30)))["outcome"] == "used"


def test_the_fetch_address_is_not_checked_beyond_its_scheme():
    """Red if a copy is judged by where it was fetched from: the same signed copy from any https host is used (SB-0520
    is the scheme only; hosting confers no trust, decision 0050 point 6)."""
    v = vec("list", 12)
    v["input"]["fetched_from"] = "https://some-other-host.example.test/anything.jws"
    assert run(v)["outcome"] == "used"


def test_a_new_copy_with_a_revoked_signer_is_discarded_even_before_the_compromise_date():
    """Red if the compromise-date exception of SB-0533 is applied to a NEW copy: a copy fetched now, signed with a
    revoked certificate, is discarded though the entry's invalidity date is later than now. A copy already held keeps
    the exception (TV-LIST-017)."""
    held_vector = vec("list", 17)
    text = (REPO / "spec/test-vectors" / held_vector["context"]["held_copies"][0]["list"]).read_text(encoding="ascii").strip()
    new = copy.deepcopy(held_vector)
    new["context"]["held_copies"] = []
    new["input"]["body"] = text
    new["time"] = new["context"]["time"] = 1793602800  # before the compromise date: the exception would apply to a held copy
    out = run(new)
    assert out["outcome"] == "absent" and out["reason"] == "signer-revoked", out
    assert run(held_vector)["outcome"] == "kept"


# ------------------------------------------------------------------------------------------------------------ 0051
def _band(ref: str, lo=10_000, hi=25_000) -> dict:
    return {"lower": {"value": lo, "reference": ref, "units": "M"}, "upper": {"value": hi, "reference": ref, "units": "M"}}


def test_client_a_cooperative_zone_is_checked_against_the_requests_band_on_its_range():
    """Red if the client skips the band for a cooperative zone (decision 0061): the area, 15,000 to 22,000 m barometric, passes
    a band its range meets and is an anomaly against one its range does not meet."""
    v = vec("aq", 104)
    ok = _rebind(v, lambda c: c["query"].update(vertical=_band("barometric")))
    assert run(ok) == {"outcome": "accepted", "anomalies": []}
    out_of_band = run(_rebind(v, lambda c: c["query"].update(vertical=_band("barometric", 0, 1000))))
    assert [a["reason"] for a in out_of_band["anomalies"] if "zone" in a] == ["area"] and out_of_band["fault_report"] == "content-invalid"


def test_an_ois_selects_a_cooperative_zone_by_the_range_of_the_band():
    """Red if the OIS's selection of cooperative zones stops comparing the band with the area's barometric range."""
    v = vec("aq", 1)
    with_band = lambda lo, hi: with_body(v, resign(v["input"]["body"], lambda c: c["query"].update(vertical=_band("barometric", lo, hi))))  # noqa: E731
    inside, outside = run(with_band(10_000, 25_000)), run(with_band(0, 1000))
    assert inside["outcome"] == outside["outcome"] == "accepted"
    assert inside["cooperative_zones"] and outside["cooperative_zones"] == []


def test_a_vertical_limit_with_a_bound_that_is_not_barometric_cannot_be_applied():
    """Red if a vertical limit with a geometric bound, either bound or both, is applied (decision 0061, point 7): the
    authorization is `limit-not-evaluable`, a query band like it is malformed."""
    alt = lambda value, ref: {"value": value, "reference": ref, "units": "M"}  # noqa: E731
    v = vec("aq", 1)
    for lower, upper in (("geometric", "barometric"), ("barometric", "geometric"), ("geometric", "geometric")):
        bad = {"lower": alt(1, lower), "upper": alt(9, upper)}
        assert _reason(run(_query_with_authorization(0, lambda c: c.update(vertical=bad))), 0) == "limit-not-evaluable", (lower, upper)
        refused(run(with_body(v, resign(v["input"]["body"], lambda c: c["query"].update(vertical=bad)))), "malformed", 400, 2)


def _link(operators=None, vertical=None):
    from sbtools.verifier import areas
    claims = {"airspace": {"regions": ["XAAA"]}}
    if operators is not None:
        claims["operators"] = operators
    if vertical is not None:
        claims["vertical"] = _band("barometric", *vertical)
    return areas.Link.of(0, claims)


def _view(alt: float):
    from sbtools import payloads
    return payloads.PositionView("f", "a", T, 5, 0.0, 0.0, alt, alt, False, False, "nominal")


def test_an_identified_flight_is_dropped_when_every_chain_it_names_has_something_outside():
    """Red if the client drops the flight only when every chain's operator is outside, or only when every chain's
    position is: here the operator is outside chain 1 and the position outside chain 2, so each chain has one limit
    against it and the flight is dropped. Red also if one chain that holds both stops the drop."""
    from sbtools.verifier.identification import outside_every_chain
    chain1 = [_link(operators=["b"])]  # operator a is outside
    chain2 = [_link(vertical=(0, 100))]  # altitude 500 is outside
    chain3 = [_link(operators=["a"], vertical=(0, 1000))]  # inside both
    assert outside_every_chain([chain1, chain2], "a", _view(500))
    assert not outside_every_chain([chain1, chain3], "a", _view(500))
    assert not outside_every_chain([chain2, chain3], "a", _view(500))
    assert outside_every_chain([chain1], "a", None) and not outside_every_chain([chain2], "a", None)  # no held position: no vertical check
    assert not outside_every_chain([], "a", _view(500))


def test_a_capped_warning_and_a_credential_without_identification_scope():
    """Red if a `capped` warning names a jti other than its chain's root credential, or an authorization of a valid chain
    without the identification scope is accepted or warned about in an identification answer (decision 0051 points 5, 7)."""
    for n in range(1, 34):
        v = vec("id", n)
        if v["role"] != "ois" or v["expected"].get("outcome") != "accepted":
            continue
        out = run(v)
        roots = {c["authorizations"][0] for c in out["chains"]}
        for w in out["warnings"]:
            if w["code"] == "region-dropped" and w.get("reason") == "capped":
                assert w["jti"] in roots, (v["id"], w)
        accepted = {a["jti"] for a in out["accepted"]}
        assert accepted == {j for c in out["chains"] for j in c["authorizations"]}, v["id"]


# ------------------------------------------------------------------------------------------------------------ 0054
XA, XB = "pki/TEST-ONLY-mock-xa-root.cert.pem", "pki/TEST-ONLY-mock-xb-root.cert.pem"
XA_CRLS = ["pki/TEST-ONLY-mock-xa-ca.crl.pem", "pki/TEST-ONLY-mock-xa-root.crl.pem", "pki/TEST-ONLY-mock-xb-root.crl.pem"]


def _held_for_states(xa=(XA,), xb=(XB,), trust=()):
    ctx = {"time": T, "trust_anchors": list(trust), "crls": XA_CRLS,
           "states": [{"code": "xa", "authorities": [], "statements": [], "anchors": list(xa), "cas": []},
                      {"code": "xb", "authorities": [], "statements": [], "anchors": list(xb), "cas": []}]}
    return _held.load({"context": ctx}, REPO)


def _check(h, name, **kw):
    ident = BUILT.identities[name]
    return h.check_cert(ident.x5c, ident.participant, kw.get("named_cas"), None)


def test_the_two_mock_cas_share_a_name_and_the_roots_differ():
    """Red if the test world's two mock issuing CAs stop sharing one subject name (the attack the rule stops), or if the
    two mock roots share a key."""
    a, b = BUILT.identities["mock-xa-ca"], BUILT.identities["mock-xb-ca"]
    assert a.cert.subject == b.cert.subject and a.thumbprint != b.thumbprint
    assert BUILT.identities["mock-xa-root"].thumbprint != BUILT.identities["mock-xb-root"].thumbprint
    for name in ("client-v-xa", "client-v-xa-misissued", "ois-x-xa", "ois-x-xa-misissued", "tester-t-xa", "tester-t-xa-misissued"):
        assert BUILT.identities[name].participant.startswith("urn:sb:xa:")
    assert BUILT.identities["client-v-xa"].participant == BUILT.identities["client-v-xa-misissued"].participant == "urn:sb:xa:client-v"


@pytest.mark.parametrize("who", ["client-v", "ois-x", "tester-t"])
def test_a_participants_path_must_end_at_an_anchor_of_the_state_its_id_names(who):
    """Red if the certificate check takes the flat anchor list (or the union of all states' anchors) for a participant
    ID that names a state: the same ID under the xb root must fail as a path failure, for a data client, an OIS and a
    tester alike."""
    h = _held_for_states()
    good = _check(h, f"{who}-xa")
    assert good.ok, good.reason
    bad = _check(h, f"{who}-xa-misissued")
    assert not bad.ok and bad.reason == "path"
    # The attack: the CA of the same name is named by the receiver, and still the path ends at the wrong root.
    ca = BUILT.identities["mock-xa-ca"].cert.subject.rfc4514_string()
    assert not _check(h, f"{who}-xa-misissued", named_cas=[ca]).ok
    assert _check(h, f"{who}-xa", named_cas=[ca]).ok
    # A receiver that trusts the xb root for xb's IDs does not trust it for xa's.
    assert not _held_for_states(xa=(XA,), xb=(XA, XB)).check_cert(BUILT.identities[f"{who}-xa-misissued"].x5c, f"urn:sb:xa:{who}", None, None).ok


def test_the_anchors_for_an_id_follow_its_assigner():
    """Red if `test` stops meaning the trial's flat anchor list, or an assigner with no configured state gets anchors."""
    h = _held_for_states(trust=(XA, XB))
    assert [a.subject for a in h.anchors_for("urn:sb:test:x")] == [BUILT.identities[n].cert.subject for n in ("mock-xa-root", "mock-xb-root")]
    assert [a.subject for a in h.anchors_for("urn:sb:xa:x")] == [BUILT.identities["mock-xa-root"].cert.subject]
    assert [a.subject for a in h.anchors_for("urn:sb:xb:x")] == [BUILT.identities["mock-xb-root"].cert.subject]
    assert h.anchors_for("urn:sb:zz:x") == [] and h.anchors_for("garbage") == []


def _ctx_with_xa_anchors(v: dict) -> dict:
    """A check-in or answer vector whose receiver also holds the mock xa root for assigner xa."""
    v = copy.deepcopy(v)
    state = next(s for s in v["context"]["states"] if s["code"] == "xa")
    state["anchors"] = [*state["anchors"], XA]
    v["context"]["crls"] = [*v["context"]["crls"], "pki/TEST-ONLY-mock-xa-ca.crl.pem", "pki/TEST-ONLY-mock-xa-root.crl.pem"]
    return v


def test_an_ois_check_in_under_the_wrong_states_root_is_a_certificate_failure():
    """Red if the check-in's signer is checked under the flat anchors: OIS `urn:sb:xa:ois-x` with its good certificate is
    accepted, and with the certificate issued under the xb root refused 401 `unauthenticated` at step 3 (unsigned)."""
    v = _ctx_with_xa_anchors(vec("ci", 1))
    ois = "urn:sb:xa:ois-x"

    def signed_by(name):
        return with_body(v, resign(v["input"]["body"], lambda c: c.update(iss=ois), signer=name))

    assert run(signed_by("ois-x-xa"))["outcome"] == "accepted"
    refused(run(signed_by("ois-x-xa-misissued")), "unauthenticated", 401, 3)


@pytest.mark.parametrize("suite,n", [("aq", 23), ("id", 34)])
def test_an_answer_signed_with_the_misissued_certificate_is_discarded_signature_invalid(suite, n):
    """Red if an answer's signer is checked under the flat anchors: OIS `urn:sb:xa:ois-x` signs a good answer with its
    certificate under the xa root and is accepted; with the xb one it is discarded `signature-invalid`."""
    v = _ctx_with_xa_anchors(vec(suite, n))
    v["context"]["check_in"]["ois"] = "urn:sb:xa:ois-x"

    def signed_by(name):
        return with_response(v, resign(v["input"]["response"]["body"], lambda c: c.update(iss="urn:sb:xa:ois-x"), signer=name))

    assert run(signed_by("ois-x-xa"))["outcome"] == "accepted"
    _discard(run(signed_by("ois-x-xa-misissued")), "signature-invalid")


def test_a_context_with_one_flat_anchor_list_still_means_the_trial_root():
    """Red if an existing vector's flat `trust_anchors` stops serving assigner `test`: its OIS check-in is accepted."""
    assert run(vec("ci", 1))["outcome"] == "accepted"


# ---------------------------------------------------------------------------------------------------------- L-15
def test_the_largest_legal_query_fits_under_p48():
    """Red if P-48 is put below the size of a request with 64 credentials, 64 delegations of the largest fixture
    sizes, 50 named regions and 1,000 polygon vertices: its body must be over 256,000 (P-23) and under 2,048,000 bytes."""
    from sbtools import payloads
    files = sorted((REPO / VREL / "fixtures" / "authorizations").glob("*.jws"))
    texts = [f.read_text(encoding="ascii").strip() for f in files]
    creds = [t for t in texts if "parent" not in jws.parse(t).claims]
    delegations = [t for t in texts if "parent" in jws.parse(t).claims]
    credential, delegation = max(creds, key=len), max(delegations, key=len)
    vertices = [(round(0.5 + 0.4 * (i % 100) / 100, 4), round(0.5 + 0.4 * (i // 100) / 10, 4)) for i in range(1000)]
    polygons = [{"polygon": payloads.polygon(vertices[i * 100:(i + 1) * 100])} for i in range(10)]
    regions = [{"region": f"X{chr(65 + i // 26)}{chr(65 + i % 26)}A"} for i in range(50)]
    v = vec("aq", 1)

    def edit(c):
        c["authorizations"] = [credential] * 64 + [delegation] * 64
        c["query"]["areas"] = regions + polygons

    body = resign(v["input"]["body"], edit)
    size = len(body.encode("utf-8"))
    assert 256_000 < size < 2_048_000, size
    assert run(with_body(v, body)).get("code") != "request-too-large"
    print(f"L-15 request body: {size} bytes ({len(credential)} and {len(delegation)} bytes per credential and delegation)")
