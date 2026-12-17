"""The codes of V0, held once, and the check that a V0 sender sends no other (decision 0064, point 3; SB-0915).

The schemas check an error code, a warning, a sub-reason and a fault-report code by their form only. What a sender may
send is the list of the version its `sb_ver` names, section 9's tables: for core 0.0, V0, the lists of
`sbtools.constants`, which the traceability check compares with those tables. A message that names another version is not
this module's to judge: its codes belong to that version's lists.
"""
from __future__ import annotations

import re

from . import constants

PROBLEM_PREFIX = "urn:sb:problem:"
CODE_FORM = re.compile(r"[a-z]+(-[a-z]+)*")
V0_CORE = "0.0"

KINDS = ("error code", "warning", "sub-reason", "fault-report code", "drop reason")


def v0_list(kind: str) -> tuple[str, ...]:
    """The codes of V0 of one kind."""
    return {
        "error code": tuple(constants.ERROR_CODES),
        "warning": constants.WARNING_CODES,
        "sub-reason": constants.SUB_REASONS,
        "fault-report code": constants.FAULT_REPORT_CODES,
        "drop reason": constants.DROP_REASONS,
    }[kind]


def names_v0(claims: object) -> bool:
    """The message names core 0.0 in its `sb_ver`: the only messages whose sender this module holds to V0's lists."""
    return isinstance(claims, dict) and isinstance(claims.get("sb_ver"), dict) and claims["sb_ver"].get("core") == V0_CORE


def _problem_codes(problem: object) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if not isinstance(problem, dict):
        return found
    kind = problem.get("type")
    if isinstance(kind, str) and kind.startswith(PROBLEM_PREFIX):
        found.append(("error code", kind[len(PROBLEM_PREFIX):]))
    for r in problem.get("rejected") or []:
        if isinstance(r, dict) and isinstance(r.get("reason"), str):
            found.append(("sub-reason", r["reason"]))
    return found


def _warning_codes(warnings: object) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for w in warnings if isinstance(warnings, list) else []:
        if not isinstance(w, dict) or not isinstance(w.get("code"), str):
            continue
        found.append(("warning", w["code"]))
        if w["code"] == "credential-rejected" and isinstance(w.get("reason"), str):
            found.append(("sub-reason", w["reason"]))
        if w["code"] == "region-dropped" and isinstance(w.get("reason"), str):
            found.append(("drop reason", w["reason"]))
    return found


def emitted(typ: str, claims: object) -> list[tuple[str, str]]:
    """Every code of the four kinds a message of this typ carries, as (kind, code). `typ` is the JWS typ, or
    `application/problem+json` for the body of an unsigned error."""
    if not isinstance(claims, dict):
        return []
    if typ == "sb-problem+jwt":
        return _problem_codes(claims.get("problem"))
    if typ == "application/problem+json":
        return _problem_codes(claims)
    if typ in ("sb-area-response+jwt", "sb-id-response+jwt"):
        found = _warning_codes(claims.get("warnings"))
        applied = claims.get("area_applied")
        for item in (applied.get("items") if isinstance(applied, dict) and isinstance(applied.get("items"), list) else []):
            if isinstance(item, dict) and isinstance(item.get("reason"), str):
                found.append(("drop reason", item["reason"]))
        return found
    if typ == "sb-fault-report+jwt":
        return [("fault-report code", claims["code"])] if isinstance(claims.get("code"), str) else []
    return []


def violations(typ: str, claims: object, *, v0: bool | None = None) -> list[str]:
    """The codes a V0 sender sent that section 9 does not list for V0, each as a sentence. A message is V0's when it names
    core 0.0 in its `sb_ver` (`v0` overrides that: an unsigned error has none, and an example of the specification is V0's
    by being one). Nothing is said of a message that names another version."""
    if not (names_v0(claims) if v0 is None else v0):
        return []
    return [f"{kind} {code!r} is not one of the {len(v0_list(kind))} {kind}s that section 9 lists for V0"
            for kind, code in emitted(typ, claims) if code not in v0_list(kind)]


def outcome_codes(outcome: dict) -> list[tuple[str, str]]:
    """The codes of the four kinds a verifier's outcome says the receiver sends: a refusal's code, the sub-reasons it lists,
    the warnings an answer carries and the fault report an answer or a receipt gets. The `code` of an accepted outcome is the
    sender's, read back, and is no code the verifier sends."""
    found: list[tuple[str, str]] = []
    if outcome.get("outcome") == "refused" and isinstance(outcome.get("code"), str):
        found.append(("error code", outcome["code"]))
    for r in outcome.get("rejected") or []:
        if isinstance(r, dict) and isinstance(r.get("reason"), str):
            found.append(("sub-reason", r["reason"]))
    found += _warning_codes(outcome.get("warnings"))
    for item in outcome.get("items") or []:
        if isinstance(item, dict) and isinstance(item.get("reason"), str):
            found.append(("drop reason", item["reason"]))
    reports = outcome.get("fault_report")
    if isinstance(reports, dict):
        reports = reports.get("code")
    if isinstance(reports, str):
        found.append(("fault-report code", reports))
    for r in outcome.get("fault_reports") or []:
        if isinstance(r, dict) and isinstance(r.get("code"), str):
            found.append(("fault-report code", r["code"]))
    return found


def outcome_violations(outcome: dict) -> list[str]:
    """The codes the verifier says the receiver sends that are not V0's: a defect of the verifier, or of a vector."""
    return [f"the outcome sends the {kind} {code!r}, which section 9 does not list for V0"
            for kind, code in outcome_codes(outcome) if code not in v0_list(kind)]


def _bodies(inp: dict):
    """The messages a vector's input brings, as (typ, claims): its request body, and the response it brings, a compact JWS
    or the JSON body of an unsigned error. An unsigned error names no version and is the sender's whatever it says: the
    vectors that bring one from a later minor have no way to name it, so none is judged here."""
    from . import jws
    for text in (inp.get("body"), (inp.get("response") or {}).get("body")):
        if not isinstance(text, str):
            continue
        try:
            parsed = jws.parse(text)
        except jws.JwsError:
            continue
        typ = parsed.header.get("typ")
        if isinstance(typ, str):
            yield typ, parsed.claims


def vector_violations(vector: dict) -> list[str]:
    """The codes that a message of the vector's input, naming core 0.0, carries and section 9 does not list for V0."""
    found: list[str] = []
    for typ, claims in _bodies(vector.get("input") or {}):
        found += violations(typ, claims)
    return found
