"""Decisions 0062 and 0064: the query cap at 2,048 kB; codes checked by their form, and the extension points tested.

Each `check_*` function states, from the decisions and the requirements they set (SB-0625, SB-0710, SB-0915, SB-0916, SB-0923,
SB-0924, SB-0942, SB-1303, SB-0342), what the verifier, the schemas or the tools must do for some vectors, written from the
rule and from the test world, not from what the verifier prints. In the world the receiver's clock is 2 November 2026,
supports every minor of core 0, and the messages of a later minor name core 0.1. A test runs each check on the real code;
the table of mutations runs it on a mutant, and the check must fail. The rows of the two tables of mutants are named in
the first column of MUTATIONS, by their number (A1 to A8 and B1); the mutants beside them are marked "beside the table".
"""
from __future__ import annotations

import copy
import json
import re
import shutil

import pytest

from conftest import REPO
from protocol_helpers import VREL, WORLD, copy_tree
from sbtools import codes, constants, jws, pki as pkimod
from sbtools.ids import det_uuid
from sbtools.schemas import Schemas
from sbtools.verifier import compute, client as client_mod, envelope

VEC = REPO / VREL / "suites"
J = lambda n: det_uuid(n)  # noqa: E731
BUILT = pkimod.build(WORLD["pki"])
BY_THUMB = {i.thumbprint: name for name, i in BUILT.identities.items()}
V0_ALL = {c for kind in codes.KINDS for c in codes.v0_list(kind)}


def vec(suite: str, n: int) -> dict:
    return json.loads((VEC / suite / f"TV-{suite.upper()}-{n:03d}.json").read_text(encoding="utf-8"))


def run(suite: str, n: int) -> dict:
    return compute(vec(suite, n), REPO)


def resign(compact: str, edit) -> str:
    """The compact JWS again, its claims edited, signed by its own signer."""
    parsed = jws.parse(compact)
    claims = copy.deepcopy(parsed.claims)
    edit(claims)
    return jws.sign(copy.deepcopy(parsed.header), claims, BUILT.identities[BY_THUMB[parsed.header["x5t#S256"]]].key)


def with_body(v: dict, body: str) -> dict:
    v = copy.deepcopy(v)
    v["input"]["body"] = body
    return v


# ------------------------------------------------------------------------------------------------------- mutants
def _wrap_schemas(mp, extra):
    """Every schema check also reports what `extra(schemas, rel, instance)` returns: a mutant that adds a rule to the schemas."""
    errors, without_payloads = Schemas.errors, Schemas.errors_without_payloads
    mp.setattr(Schemas, "errors", lambda self, rel, inst: errors(self, rel, inst) + extra(self, rel, inst))
    mp.setattr(Schemas, "errors_without_payloads",
               lambda self, rel, inst: without_payloads(self, rel, inst) + extra(self, rel, inst))


def _refuse_unknown_fields(mp, tmp_path):
    """Row A1: a receiver refuses a message with a field its schema does not name."""
    def extra(schemas, rel, inst):
        props = schemas.files.get(rel, {}).get("properties")
        if isinstance(inst, dict) and isinstance(props, dict) and any(k not in props for k in inst):
            return ["an unknown field"]
        return []

    _wrap_schemas(mp, extra)
    return {}


def _unknown_error_code_is_malformed(mp, tmp_path):
    """Row A2: a code that V0 does not list is not the message expected: the error is discarded, not acted on by its status."""
    mp.setattr(client_mod, "error_class", lambda code, status: client_mod.envelope.class_of(code) if code in constants.ERROR_CODES else None)
    return {}


def _closed_error_codes(mp, tmp_path):
    """Beside row A2: the schemas list the error codes again, as before decision 0064."""
    def extra(schemas, rel, inst):
        if rel == "messages/problem.json" and isinstance(inst.get("problem"), dict):
            kind = str(inst["problem"].get("type", ""))
        elif rel in ("common/problem-details.json", "common/unsigned-problem.json"):
            kind = str(inst.get("type", ""))
        else:
            return []
        return [] if kind.removeprefix("urn:sb:problem:") in constants.ERROR_CODES else ["a code the schema does not list"]

    _wrap_schemas(mp, extra)
    return {}


def _every_unknown_code_is_fix(mp, tmp_path):
    """Beside row A2: a code the sender does not know is Fix whatever its status."""
    mp.setattr(client_mod, "error_class",
               lambda code, status: client_mod.envelope.class_of(code) if code in constants.ERROR_CODES else "fix")
    return {}


def _closed_warnings(mp, tmp_path):
    """Row A3: the answer is refused, the schema listing the warnings again."""
    def extra(schemas, rel, inst):
        if rel in ("messages/area-response.json", "messages/id-response.json"):
            return ["a warning the schema does not list" for w in inst.get("warnings", []) if w.get("code") not in constants.WARNING_CODES]
        return []

    _wrap_schemas(mp, extra)
    return {}


def _answer_counts_as_whole(mp, tmp_path):
    """Row A3: an answer that carries a warning counts as answered whole."""
    finish = client_mod.finish

    def whole(*args, **kwargs):
        out = finish(*args, **kwargs)
        out.pop("answered", None)
        return out

    mp.setattr(client_mod, "finish", whole)
    return {}


def _closed_sub_reasons(mp, tmp_path):
    """Row A4: the answer is refused, the schema listing the sub-reasons again."""
    def extra(schemas, rel, inst):
        if rel in ("messages/area-response.json", "messages/id-response.json"):
            return ["a sub-reason the schema does not list" for w in inst.get("warnings", [])
                    if w.get("code") == "credential-rejected" and w.get("reason") not in constants.SUB_REASONS]
        return []

    _wrap_schemas(mp, extra)
    return {}


def _rejected_authorization_not_counted(mp, tmp_path):
    """Beside row A4: an authorization whose sub-reason the client does not know is not counted as rejected."""
    finish = client_mod.finish

    def forgetful(*args, **kwargs):
        out = finish(*args, **kwargs)
        out["authorizations_rejected"] = [r for r in out.get("authorizations_rejected", []) if r["reason"] in constants.SUB_REASONS]
        if not out["authorizations_rejected"]:
            del out["authorizations_rejected"]
        return out

    mp.setattr(client_mod, "finish", forgetful)
    return {}


def _closed_fault_codes(mp, tmp_path):
    """Row A5: the report is refused as malformed, the schema listing the six codes again."""
    def extra(schemas, rel, inst):
        return ["a code the schema does not list"] if rel == "messages/fault-report.json" and inst.get("code") not in constants.FAULT_REPORT_CODES else []

    _wrap_schemas(mp, extra)
    return {}


def _ignore_the_unknown_claim(mp, tmp_path):
    """Row A6: an authorization's unknown claim is ignored: every claim counts as one the schema names."""
    original = Schemas.__init__

    class AllKnown(dict):
        def __contains__(self, key):
            return True

    def init(self, root):
        original(self, root)
        self.files["messages/authorization.json"] = {**self.files["messages/authorization.json"],
                                                     "properties": AllKnown(self.files["messages/authorization.json"]["properties"])}

    mp.setattr(Schemas, "__init__", init)
    return {}


def _schemas_with(tmp_path, edit):
    """The schemas, copied under tmp_path, with `edit(folder)` applied to the copy: a Schemas that reads it."""
    shutil.copytree(REPO / "spec" / "schemas", tmp_path / "spec" / "schemas")
    edit(tmp_path / "spec" / "schemas")
    return Schemas(tmp_path)


def _loose_pattern(mp, tmp_path):
    """Row A7: the form of a code is any string."""
    def edit(folder):
        path = folder / "common" / "code.json"
        d = json.loads(path.read_text(encoding="utf-8"))
        del d["pattern"]
        del d["$defs"]["problem_type"]["pattern"]
        path.write_text(json.dumps(d), encoding="utf-8")

    return {"schemas": _schemas_with(tmp_path, edit)}


def _vector_comparison_removed(mp, tmp_path):
    """Row A8: the tools no longer compare the codes a V0 sender emits with section 9's list."""
    mp.setattr(codes, "violations", lambda *args, **kwargs: [])
    return {}


def _outcome_comparison_removed(mp, tmp_path):
    """Beside row A8: the verifier no longer compares the codes it sends with section 9's list."""
    mp.setattr(codes, "outcome_violations", lambda outcome: [])
    return {}


def _constants_drift(mp, tmp_path):
    """Beside row A8: constants.py lists a sub-reason section 9 does not, and leaves out an error code it does."""
    text = (REPO / "tools" / "sbtools" / "constants.py").read_text(encoding="utf-8")
    text = text.replace('    "ois-blocked": (403, "stop"),\n', "").replace('"client-not-listed",\n)', '"client-not-listed", "made-up-reason",\n)')
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "constants.py"
    path.write_text(text, encoding="utf-8")
    return {"constants": path}


def _table_comparison_removed(mp, tmp_path):
    """Beside row A8: the traceability check no longer compares constants.py with section 9's tables."""
    from checks import traceability
    mp.setattr(traceability, "check_codes", lambda st, constants_path: None)
    return {**_constants_drift(mp, tmp_path)}


def _enum_of_codes_back(mp, tmp_path):
    """Beside row A7: a schema lists the fault-report codes again."""
    def edit(folder):
        path = folder / "messages" / "fault-report.json"
        text = path.read_text(encoding="utf-8")
        path.write_text(text.replace('"code": {"$ref": "../common/code.json"', '"code": {"enum": ["signature-invalid", "malformed"]'), encoding="utf-8")

    return {"folder": _schemas_with(tmp_path, edit).dir}


def _cap_back_at_1024(mp, tmp_path):
    """Row B1: the cap of a query is 1,024 kB again."""
    mp.setattr(envelope, "MAX_QUERY_BODY", 1_024_000)
    return {}


def _cap_unit_is_1024_bytes(mp, tmp_path):
    """Beside row B1: 1 kB is 1,024 bytes."""
    mp.setattr(envelope, "MAX_QUERY_BODY", 2_048 * 1024)
    return {}


def _closed_drop_reasons(mp, tmp_path):
    """Row C1: the answer is refused, the schema listing the reasons of a dropped region or item again."""
    def extra(schemas, rel, inst):
        if rel not in ("messages/area-response.json", "messages/id-response.json"):
            return []
        bad = [w for w in inst.get("warnings", []) if w.get("code") == "region-dropped" and w.get("reason") not in constants.DROP_REASONS]
        items = (inst.get("area_applied") or {}).get("items", [])
        bad += [i for i in items if "reason" in i and i["reason"] not in constants.DROP_REASONS]
        return ["a reason the schema does not list"] if bad else []

    _wrap_schemas(mp, extra)
    return {}


def _unknown_item_reason_is_an_anomaly(mp, tmp_path):
    """Row C2: a dropped item whose reason the client does not know is an anomaly of its label."""
    finish = client_mod.finish
    original = client_mod.compute_client

    def strict(vector, held):
        out = original(vector, held)
        if out.get("outcome") == "accepted":
            from sbtools import jws as _jws
            claims = _jws.parse(vector["input"]["response"]["body"]).claims
            for i in claims["area_applied"]["items"]:
                if i.get("reason") not in (None, *constants.DROP_REASONS):
                    out["anomalies"] = out["anomalies"] + [{"item": i["index"], "reason": "label"}]
        return out

    from sbtools import verifier
    mp.setitem(verifier.DISPATCH, ("client", "area-answer"), strict)
    return {}


def _no_rerun_for_an_unknown_reason(mp, tmp_path):
    """Row C3: the client's rerun of a dropped item is skipped when it does not know the item's reason."""
    reclassify = client_mod.reclassify
    state = {}

    def skip(item, chains):
        return None if state.get("unknown") else reclassify(item, chains)

    original = client_mod.compute_client

    def wrapped(vector, held):
        from sbtools import jws as _jws
        claims = _jws.parse(vector["input"]["response"]["body"]).claims
        state["unknown"] = any(i.get("reason") not in (None, *constants.DROP_REASONS) for i in claims["area_applied"]["items"])
        return original(vector, held)

    mp.setattr(client_mod, "reclassify", skip)
    from sbtools import verifier
    mp.setitem(verifier.DISPATCH, ("client", "area-answer"), wrapped)
    return {}


def _closed_status(mp, tmp_path):
    """Rows D1, D2: the schemas list the statuses of V0 again."""
    def extra(schemas, rel, inst):
        status = inst.get("status") if rel == "common/problem-details.json" else (inst.get("problem") or {}).get("status") if rel == "messages/problem.json" else None
        return ["a status the schema does not list"] if status is not None and status not in (400, 401, 403, 413, 429, 503) else []

    _wrap_schemas(mp, extra)
    return {}


def _no_status_per_code(mp, tmp_path):
    """Row D3: a code of V0 may come with any status the schema accepts."""
    def edit(folder):
        path = folder / "common" / "problem-details.json"
        d = json.loads(path.read_text(encoding="utf-8"))
        d["allOf"] = [c for c in d["allOf"] if "required" in c.get("then", {})]
        path.write_text(json.dumps(d), encoding="utf-8")

    return {"schemas": _schemas_with(tmp_path, edit)}


# ----------------------------------------------------------------------------------------------------- the checks
def check_an_unknown_optional_field_is_ignored(**_):
    """Row A1, SB-1303 (TV-VER-001, TV-VER-002, TV-VER-003): a query, a check-in and an answer that each carry one field the
    receiver's schema does not name are accepted, and the rest is acted on as in the vector without the field."""
    assert run("ver", 1)["outcome"] == "accepted" and run("ver", 1)["flights"] == [det_uuid("flight:F1")]
    assert run("ver", 2)["outcome"] == "accepted" and run("ver", 2)["status"] == 200
    assert run("ver", 3) == {"outcome": "accepted", "anomalies": []}


ERROR_VECTORS = [  # (vector, the code it brings, what the sender does about it): a 4xx other than 401, 403 and 429 is Fix
    (161, "payload-too-deep", "fix"), (162, "too-many-tags", "fix"), (163, "region-embargoed", "stop"),
    (164, "certificate-pinned", "stop"), (165, "quota-exhausted", "wait"), (166, "maintenance-window", "wait"),
]


def check_an_unknown_error_code_is_acted_on_by_its_status(**_):
    """Row A2, SB-0916 (TV-AQ-161 to TV-AQ-166): an error whose code V0 does not list is accepted as an error and acted on by
    its HTTP status: a signed 400 and 413 as Fix, a signed 403 and an unsigned 401 as Stop, an unsigned 429 and 503 as Wait.
    A code V0 lists keeps its own class, whatever the status."""
    for n, code, cls in ERROR_VECTORS:
        assert run("aq", n) == {"outcome": "accepted", "code": code, "class": cls}, n
    assert run("aq", 107) == {"outcome": "accepted", "code": "scope-not-granted", "class": "stop"}
    for status, cls in ((429, "wait"), (503, "wait"), (401, "stop"), (403, "stop"), (400, "fix"), (404, "fix"), (409, "fix"), (413, "fix")):
        assert client_mod.error_class("a-code-of-a-later-minor", status) == cls, status
    assert client_mod.error_class("clock-skew", 401) == "fix", "a code V0 lists is read by its class, not its status"
    assert client_mod.error_class("a-code-of-a-later-minor", 500) is None, "SB-0916 says nothing of a 5xx other than a 503"


def check_an_unknown_warning_is_an_answer_in_part(**_):
    """Row A3, SB-0923 (TV-AQ-167): an answer with a warning V0 does not list is accepted, with no anomaly, and counted as
    answered in part; an answer with no warning, TV-AQ-110, carries no such count."""
    assert run("aq", 167) == {"outcome": "accepted", "anomalies": [], "answered": "in-part"}
    assert run("aq", 110) == {"outcome": "accepted", "anomalies": []}


def check_an_unknown_sub_reason_rejects_the_authorization(**_):
    """Row A4, SB-0924 (TV-AQ-168): an answer that rejects the third authorization of the request, C1-w01, for a sub-reason
    V0 does not list is accepted, an answer in part, and the authorization counts as rejected for the sub-reason as given."""
    assert run("aq", 168) == {"outcome": "accepted", "anomalies": [], "answered": "in-part",
                              "authorizations_rejected": [{"jti": J("C1-w01"), "reason": "issuer-embargoed"}]}


def check_an_unknown_fault_report_code_is_accepted(**_):
    """Row A5, SB-0942 (TV-ERR-004): a fault report whose code is of the form and not one of the six is accepted, with 202 and
    a receipt bound to it, as the valid report of TV-ERR-015 is; one whose code is not of the form is malformed at gate 2."""
    got, valid = run("err", 4), run("err", 15)
    assert (got["outcome"], got["status"]) == ("accepted", 202)
    assert got["receipt"]["iss"] == valid["receipt"]["iss"] and got["receipt"]["aud"] == valid["receipt"]["aud"]
    v = vec("err", 15)
    bad = compute(with_body(v, resign(v["input"]["body"], lambda c: c.update(code="Not A Code"))), REPO)
    assert (bad["outcome"], bad["code"], bad["status"], bad["gate"]) == ("refused", "malformed", 400, 2)


def check_an_unknown_claim_in_an_authorization_is_rejected(**_):
    """Row A6, SB-0342 (TV-VER-004), the control: the credential that carries a claim the schema does not name is rejected as
    unknown-claim, naming it, and the request is refused credential-invalid, signed, at gate 7."""
    out = run("ver", 4)
    assert (out["outcome"], out["code"], out["signed"], out["gate"]) == ("refused", "credential-invalid", True, 7)
    assert out["rejected"][0]["reason"] == "unknown-claim" and out["rejected"][0]["claim"] == "future_claim"


BAD_FORMS = ["Upper", "two words", "", "-lead", "trail-", "double--hyphen", "under_score", "digit1", "ünïcode", " lead", "A"]
GOOD_FORMS = ["a", "malformed", "region-dropped", "a-b-c-d", "ois-not-authorized"]


def check_the_schemas_check_a_code_by_its_form(schemas=None, **_):
    """Row A7, decision 0064 (the schemas, written from the rule): a code is lower-case words joined by hyphens. Upper case, a
    space, an empty string, a hyphen at either end, two hyphens in a row, a digit and an underscore are refused in an error
    type, a warning, a sub-reason and a fault-report code; a code V0 does not list, of the form, is accepted."""
    schemas = schemas or Schemas(REPO)
    fault = jws.parse(vec("err", 15)["input"]["body"]).claims
    problem = lambda c: {"type": "urn:sb:problem:" + c, "status": 400}  # noqa: E731
    for form in BAD_FORMS:
        assert schemas.errors("common/code.json", form), repr(form)
        assert schemas.errors("common/authorization-reason.json", form), repr(form)
        assert schemas.errors("common/warning.json", {"code": form}), repr(form)
        assert schemas.errors("common/problem-details.json", problem(form)), repr(form)
        assert schemas.errors("common/unsigned-problem.json", problem(form)), repr(form)
        assert schemas.errors("messages/fault-report.json", {**fault, "code": form}), repr(form)
    for other in ("urn:sb:other:malformed", "malformed", "urn:sb:problem"):
        assert schemas.errors("common/problem-details.json", {"type": other, "status": 400}), other
    for form in GOOD_FORMS:
        assert not schemas.errors("common/code.json", form), form
        assert not schemas.errors("common/authorization-reason.json", form), form
        assert not schemas.errors("common/warning.json", {"code": form, "anything": 1}) or form in constants.WARNING_CODES, form
        assert not schemas.errors("common/problem-details.json", problem(form)) or form in constants.ERROR_CODES, form
        assert not schemas.errors("messages/fault-report.json", {**fault, "code": form}) or form == "endpoints-changed", form
    # The three warnings of V0 keep their own fields: a form that is a known code is no way round them.
    assert schemas.errors("common/warning.json", {"code": "truncated"}), "truncated needs its count"
    assert schemas.errors("common/warning.json", {"code": "region-dropped"}), "region-dropped needs its reason"
    assert not schemas.errors("common/warning.json", {"code": "truncated", "count": 3})


def check_the_tools_compare_a_v0_sender_with_section_9(tmp_path=None, **_):
    """Row A8, SB-0915 (the tools): a message that names core 0.0 and carries a code section 9 does not list for V0 is a
    finding of the vectors check: a fault-report code, an error code, a warning and a sub-reason. The same code in a message
    that names core 0.1 is not. The verifier refuses to send a code V0 does not list. The vectors check finds it in a vector
    of the repository's cases, and no vector of the repository carries one."""
    fault = vec("err", 15)
    body = lambda edit: with_body(fault, resign(fault["input"]["body"], edit))  # noqa: E731
    assert codes.vector_violations(fault) == []
    assert len(codes.vector_violations(body(lambda c: c.update(code="no-such-code")))) == 1
    assert codes.vector_violations(body(lambda c: c.update(code="no-such-code", sb_ver={"core": "0.1"}))) == []
    assert codes.vector_violations(vec("err", 4)) == [], "TV-ERR-004's sender names core 0.1"
    answer = vec("aq", 110)
    claims = jws.parse(answer["input"]["response"]["body"]).claims
    for warnings, count in (([{"code": "made-up-warning"}], 1), ([{"code": "credential-rejected", "reason": "made-up-reason", "index": 0}], 1),
                            ([{"code": "region-dropped", "reason": "made-up-reason", "index": 0}], 1)):
        assert len(codes.violations("sb-area-response+jwt", {**claims, "warnings": warnings})) == count
        assert codes.violations("sb-area-response+jwt", {**claims, "warnings": warnings, "sb_ver": {"core": "0.1"}}) == []
    error = jws.parse(vec("aq", 107)["input"]["response"]["body"]).claims
    assert len(codes.violations("sb-problem+jwt", {**error, "problem": {"type": "urn:sb:problem:made-up", "status": 403}})) == 1
    assert codes.violations("application/problem+json", {"type": "urn:sb:problem:made-up", "status": 429}, v0=True)
    assert codes.violations("application/problem+json", {"type": "urn:sb:problem:rate-limited", "status": 429}, v0=True) == []
    assert codes.outcome_violations({"outcome": "refused", "code": "made-up", "status": 400})
    assert codes.outcome_violations({"outcome": "accepted", "code": "made-up"}) == [], "an accepted outcome echoes the sender's code"
    # The check itself, on a copy of the repository whose TV-ERR-004 comes from a sender that names core 0.0.
    from checks import vectors as vectors_check
    from sbtools import generate
    root = copy_tree(tmp_path)
    cases_path = root / VREL / "suites" / "err" / "cases.json"
    cases = json.loads(cases_path.read_text(encoding="utf-8"))
    for case in cases["cases"]:
        if case["id"] == "TV-ERR-004":
            case["request"]["set"]["sb_ver"] = {"core": "0.0"}
    cases_path.write_text(json.dumps(cases, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    generate.write(generate.generate(root), root)  # the vectors of the changed case, as `make regen` writes them
    found = [f for f in vectors_check.check(root, "err") if f.reason == "sender-code"]
    assert [f.path.endswith("TV-ERR-004.json") for f in found] == [True], found


def check_the_verifier_sends_only_v0_codes(**_):
    """Row A8, beside: a verifier outcome that sends a code V0 does not list is a failure of `compute`, not an outcome."""
    from sbtools.verifier import DISPATCH
    key = ("ois", "fault-report")
    original = DISPATCH[key]
    DISPATCH[key] = lambda vector, held: {"outcome": "refused", "code": "made-up-code", "status": 400}
    try:
        try:
            run("err", 15)
        except ValueError as e:
            assert "made-up-code" in str(e)
        else:
            raise AssertionError("an outcome that sends a code V0 does not list was returned")
    finally:
        DISPATCH[key] = original


def check_constants_are_section_9s_tables(constants=None, **_):
    """Beside row A8, decision 0064 (the lists held once): constants.py holds the codes section 9 tables, with their status and
    class: the traceability check finds a code in one and not the other, and finds none in the repository."""
    from checks import traceability
    findings = [f for f in traceability.check(REPO, constants=constants) if f.reason == "code-mismatch"]
    if constants is None:
        assert findings == [], findings
        return
    text = " ".join(f.message for f in findings)
    assert "ois-blocked" in text and "made-up-reason" in text, text


def check_no_schema_lists_the_codes(folder=None, **_):
    """Row A7, beside, decision 0064, point 1: no schema holds a list of an error code, a warning, a sub-reason or a fault-report
    code as an `enum` that validates a value (a condition under `if` that maps known codes to their status, and the `not` that
    keeps a code of a later minor from being one of V0's three warnings, are not lists that validate)."""
    folder = folder or REPO / "spec" / "schemas"
    listed: list[str] = []

    def walk(node, where):
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ("if", "not"):
                    continue
                if key == "enum" and isinstance(value, list):
                    names = {str(v).removeprefix("urn:sb:problem:") for v in value}
                    if names & V0_ALL:
                        listed.append(f"{where}: {sorted(names & V0_ALL)}")
                walk(value, where)
        elif isinstance(node, list):
            for item in node:
                walk(item, where)

    for path in sorted(folder.rglob("*.json")):
        walk(json.loads(path.read_text(encoding="utf-8")), path.relative_to(folder).as_posix())
    assert listed == [], listed


def check_the_form_is_defined_once(**_):
    """Decision 0064, point 1: one pattern defines the form, in common/code.json; the form of a problem's type is that pattern
    after `urn:sb:problem:`."""
    d = json.loads((REPO / "spec" / "schemas" / "common" / "code.json").read_text(encoding="utf-8"))
    assert d["pattern"] == "^[a-z]+(-[a-z]+)*$"
    assert d["$defs"]["problem_type"]["pattern"] == "^urn:sb:problem:" + d["pattern"][1:]
    assert re.fullmatch(d["pattern"], "a-b") and not re.fullmatch(d["pattern"], "a--b")


def check_the_query_cap_is_2048_kb(**_):
    """Row B1, decision 0062, SB-0625, SB-0710 (TV-AQ-002, TV-AQ-160, TV-ID-004, TV-ID-065): P-48 is 2,048 kB at 1,000 bytes to
    the kB; a body over 2,048,000 bytes is refused 413 request-too-large at gate 1, unsigned, before parsing, one just under
    passes gate 1 and is answered; the cap of a check-in and a fault report stays 256 kB (P-23), and the worst legal request,
    TV-AQ-112, stays under the cap."""
    assert constants.PARAMETERS["P-48"] == (2048, "kB") and constants.PARAMETERS["P-23"] == (256, "kB")
    assert constants.PARAMETERS["P-17"] == (64, "credentials")
    size = lambda suite, n: len(vec(suite, n)["input"]["body"].encode("utf-8"))  # noqa: E731
    assert 2_048_000 < size("aq", 2) <= 2_048_100 and 2_048_000 < size("id", 4) <= 2_048_100
    assert 2_047_900 <= size("aq", 160) <= 2_048_000 and 2_047_900 <= size("id", 65) <= 2_048_000
    for suite, n in (("aq", 2), ("id", 4)):
        out = run(suite, n)
        assert (out["outcome"], out.get("status"), out.get("code"), out.get("signed"), out.get("gate")) == (
            "refused", 413, "request-too-large", False, 1), (suite, n)
    for suite, n in (("aq", 160), ("id", 65)):
        out = run(suite, n)
        assert (out["outcome"], out["status"]) == ("accepted", 200), (suite, n)
    assert 256_000 < size("aq", 112) < 2_048_000
    assert run("aq", 112)["outcome"] == "accepted"


def check_a_dropped_region_with_an_unknown_reason_stays_dropped(**_):
    """Row C1, SB-0925 (TV-AQ-169): an answer whose region-dropped warning gives a reason V0 does not list is accepted, with no
    anomaly, an answer in part, and the region XAAC counts as dropped, the reason as given."""
    assert run("aq", 169) == {"outcome": "accepted", "anomalies": [], "answered": "in-part",
                              "dropped": [{"index": 1, "region": "XAAC", "reason": "embargoed"}]}
    # The reason is checked by its form, in the warning and in the item of area_applied: not by a list.
    schemas = Schemas(REPO)
    claims = jws.parse(vec("aq", 169)["input"]["response"]["body"]).claims
    for form in ("Upper", "two words", "", "under_score"):
        warned = copy.deepcopy(claims)
        warned["warnings"][0]["reason"] = form
        assert schemas.errors("messages/area-response.json", warned), repr(form)
        itemed = copy.deepcopy(claims)
        itemed["area_applied"]["items"][1]["reason"] = form
        assert schemas.errors("messages/area-response.json", itemed), repr(form)


def check_a_dropped_item_with_an_unknown_reason_is_no_anomaly_of_its_label(**_):
    """Row C2, SB-0925, SB-0696 (TV-AQ-170): XAAC is outside what the chains grant (XAAA, XAAB), so the item dropped for a
    reason V0 does not list is no anomaly; the answer is accepted."""
    out = run("aq", 170)
    assert out["outcome"] == "accepted" and out["anomalies"] == [] and "fault_report" not in out


def check_the_rerun_still_applies_to_an_unknown_reason(**_):
    """Row C3, SB-0925, SB-0696 (TV-AQ-171), the control: XAAB is granted by name, so the item dropped for a reason V0 does not
    list would be kept: an anomaly, with the fault report content-invalid."""
    out = run("aq", 171)
    assert out["anomalies"] == [{"item": 1, "reason": "dropped"}] and out["fault_report"] == "content-invalid"


def check_a_later_minor_may_use_any_4xx_or_503(**_):
    """Rows D1, D2, SB-0916, decision 0064 point 7 (TV-AQ-172, TV-AQ-173): a signed 409 and an unsigned 404 error with a code V0
    does not list are acted on as Fix; the schemas take any 4xx or 503 and no other status."""
    assert run("aq", 172) == {"outcome": "accepted", "code": "state-conflict", "class": "fix"}
    assert run("aq", 173) == {"outcome": "accepted", "code": "resource-gone", "class": "fix"}
    schemas = Schemas(REPO)
    for status in (400, 404, 409, 418, 499, 503):
        assert not schemas.errors("common/problem-details.json", {"type": "urn:sb:problem:a-later-code", "status": status}), status
    for status in (200, 302, 399, 500, 502, 504, 600, "409", 409.5):
        assert schemas.errors("common/problem-details.json", {"type": "urn:sb:problem:a-later-code", "status": status}), status


def check_a_code_of_v0_keeps_its_status(schemas=None, **_):
    """Row D3, SB-0917 (TV-AQ-174), the control: rate-limited, which is 429, with 409 is not the error it claims to be and is
    discarded; every code of V0 refused with a status other than its own in the schema."""
    schemas = schemas or Schemas(REPO)
    if schemas.dir == (REPO / "spec" / "schemas").resolve():
        assert run("aq", 174) == {"outcome": "discarded"}
    for code, (status, _cls) in constants.ERROR_CODES.items():
        other = 409 if status != 409 else 404
        assert not schemas.errors("common/problem-details.json", {"type": "urn:sb:problem:" + code, "status": status, **(
            {"versions": [{"core": "0.0"}]} if code == "unsupported-version" else {"time": 1793628000} if code == "clock-skew" else {
                "rejected": [{"index": 0, "reason": "revoked"}]} if code == "credential-invalid" else {})}) , code
        assert schemas.errors("common/problem-details.json", {"type": "urn:sb:problem:" + code, "status": other}), code


CHECKS = [check_an_unknown_optional_field_is_ignored, check_an_unknown_error_code_is_acted_on_by_its_status,
          check_an_unknown_warning_is_an_answer_in_part, check_an_unknown_sub_reason_rejects_the_authorization,
          check_an_unknown_fault_report_code_is_accepted, check_an_unknown_claim_in_an_authorization_is_rejected,
          check_the_schemas_check_a_code_by_its_form, check_the_tools_compare_a_v0_sender_with_section_9,
          check_the_verifier_sends_only_v0_codes, check_constants_are_section_9s_tables, check_no_schema_lists_the_codes,
          check_the_form_is_defined_once, check_the_query_cap_is_2048_kb,
          check_a_dropped_region_with_an_unknown_reason_stays_dropped,
          check_a_dropped_item_with_an_unknown_reason_is_no_anomaly_of_its_label,
          check_the_rerun_still_applies_to_an_unknown_reason, check_a_later_minor_may_use_any_4xx_or_503,
          check_a_code_of_v0_keeps_its_status]


@pytest.mark.parametrize("check", CHECKS, ids=lambda c: c.__name__)
def test_the_check_holds_on_the_real_verifier(check, tmp_path):
    check(tmp_path=tmp_path)


def test_the_codes_of_the_decision_are_the_ones_listed():
    """Decision 0064 and section 9: 13 error codes, 3 warnings, 17 sub-reasons (`crl-stale` among them, decision 0059) and 7
    fault-report codes (`level-not-met` among them, decision 0065), each of the form; a class for each error code by the table, and a status."""
    assert (len(constants.ERROR_CODES), len(constants.WARNING_CODES), len(constants.SUB_REASONS),
            len(constants.FAULT_REPORT_CODES), len(constants.DROP_REASONS)) == (13, 3, 17, 7, 2)
    assert set(constants.DROP_REASONS) == {"outside-authorization", "capped"}  # decision 0064, point 7
    assert "crl-stale" in constants.SUB_REASONS
    for kind in codes.KINDS:
        assert all(codes.CODE_FORM.fullmatch(c) for c in codes.v0_list(kind)), kind
        assert len(set(codes.v0_list(kind))) == len(codes.v0_list(kind)), kind
    assert {c: cls for c, (_, cls) in constants.ERROR_CODES.items() if cls == "wait"} == {"rate-limited": "wait", "unavailable": "wait"}
    assert {c for c, (s, _) in constants.ERROR_CODES.items() if s in (401, 403)} == {
        "clock-skew", "unauthenticated", "credential-invalid", "scope-not-granted", "area-outside-scope", "ois-not-authorized", "ois-blocked"}


# ----------------------------------------------------------------------------------------------------- mutations
MUTATIONS = {
    "A1: refuse on an unknown field": (check_an_unknown_optional_field_is_ignored, _refuse_unknown_fields),
    "A2: treat an unknown error code as malformed": (check_an_unknown_error_code_is_acted_on_by_its_status, _unknown_error_code_is_malformed),
    "A2 beside: the schemas list the error codes again": (check_an_unknown_error_code_is_acted_on_by_its_status, _closed_error_codes),
    "A2 beside: every unknown code is Fix": (check_an_unknown_error_code_is_acted_on_by_its_status, _every_unknown_code_is_fix),
    "A3: refuse the answer": (check_an_unknown_warning_is_an_answer_in_part, _closed_warnings),
    "A3: count it as whole": (check_an_unknown_warning_is_an_answer_in_part, _answer_counts_as_whole),
    "A4: refuse the answer": (check_an_unknown_sub_reason_rejects_the_authorization, _closed_sub_reasons),
    "A4 beside: the authorization is not counted as rejected": (check_an_unknown_sub_reason_rejects_the_authorization,
                                                                _rejected_authorization_not_counted),
    "A5: refuse as malformed": (check_an_unknown_fault_report_code_is_accepted, _closed_fault_codes),
    "A6: ignore the claim": (check_an_unknown_claim_in_an_authorization_is_rejected, _ignore_the_unknown_claim),
    "A7: loosen the pattern to any string": (check_the_schemas_check_a_code_by_its_form, _loose_pattern),
    "A7 beside: a schema lists the codes again": (check_no_schema_lists_the_codes, _enum_of_codes_back),
    "A8: remove the comparison": (check_the_tools_compare_a_v0_sender_with_section_9, _vector_comparison_removed),
    "A8 beside: the verifier's outcome is not compared": (check_the_verifier_sends_only_v0_codes, _outcome_comparison_removed),
    "A8 beside: constants.py drifts from section 9 and nothing compares": (check_constants_are_section_9s_tables, _table_comparison_removed),
    "B1: the cap back at 1,024 kB": (check_the_query_cap_is_2048_kb, _cap_back_at_1024),
    "B1 beside: 1 kB is 1,024 bytes": (check_the_query_cap_is_2048_kb, _cap_unit_is_1024_bytes),
    "C1: close the reason list again in the schema": (check_a_dropped_region_with_an_unknown_reason_stays_dropped, _closed_drop_reasons),
    "C2: treat an unknown item reason as an anomaly": (check_a_dropped_item_with_an_unknown_reason_is_no_anomaly_of_its_label,
                                                       _unknown_item_reason_is_an_anomaly),
    "C3: skip the rerun when the reason is unknown": (check_the_rerun_still_applies_to_an_unknown_reason, _no_rerun_for_an_unknown_reason),
    "D1: close the status enumeration again (signed 409)": (check_a_later_minor_may_use_any_4xx_or_503, _closed_status),
    "D3: drop the status of each code of V0": (check_a_code_of_v0_keeps_its_status, _no_status_per_code),
}


@pytest.mark.parametrize("name", list(MUTATIONS))
def test_mutation_turns_the_check_red(name, monkeypatch, tmp_path):
    check, apply = MUTATIONS[name]
    kwargs = apply(monkeypatch, tmp_path / "mutant")
    with pytest.raises(AssertionError):
        check(tmp_path=tmp_path / "check", **kwargs)


def test_constants_drift_is_found_when_the_comparison_runs(tmp_path, monkeypatch):
    """The row A8 mutation beside, without the mutant: with the comparison in place, a constants.py that lists a code section 9
    lacks, and lacks one it has, is found by the traceability check."""
    check_constants_are_section_9s_tables(**_constants_drift(monkeypatch, tmp_path))
