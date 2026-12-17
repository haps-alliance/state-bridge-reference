"""The vectors of kind check-in, receipt and check-in-plan: the check-in on both sides (sections 4 and 5)."""

from __future__ import annotations

import json
from pathlib import Path

from ... import codes, jose, params
from ...client import CheckInHandled, ClientState, HeldCheckIn, check_in
from ...http import JOSE, HttpRequest, HttpResponse
from ...ois import Fleet, OisState, build_check_in, build_check_out, check_receipt, owed
from ...state import HeldFile, Holdings
from ...trust import Trust
from ..context import own_key
from ..runner import HANDLERS, Ran
from .area_query import _fleet, _id_source, jti_recorded

_PROBLEM_PREFIX = "urn:sb:problem:"


def _text(vector: dict, root: Path, relative: str) -> str:
    """A signed file's text, trailing whitespace stripped."""
    path = root / relative
    if not path.is_file():
        raise FileNotFoundError(f"{vector.get('id', '?')}: {relative} does not exist")
    return path.read_text(encoding="utf-8").rstrip()


def _client_state(vector: dict, holdings: Holdings, root: Path) -> ClientState:
    """What the data client holds and keeps, as the context gives it; its testers' lists are lists it holds."""
    extra = holdings.extra
    own_id: str = extra["client"]  # type: ignore[assignment]
    key, x5c = own_key(own_id, root)
    tester_lists: dict = extra.get("tester_lists", {})  # type: ignore[assignment]
    limited = extra.get("remote_address") if extra.get("address_over_limit") else None
    held: dict[str, list[HeldCheckIn]] = {}
    for entry in extra.get("check_ins_held", []):  # type: ignore[union-attr]
        earlier = HeldCheckIn(tuple(entry["endpoints"]), last_used=entry.get("last_used"))
        held.setdefault(entry["ois"], []).append(earlier)
    return ClientState(
        own_id=own_id,
        key=key,
        x5c=x5c,
        trust=Trust(holdings, [HeldFile(_text(vector, root, path)) for path in tester_lists.values()]),
        manifest=tuple(extra.get("manifest", ())),  # type: ignore[arg-type]  # a fault report's context has none
        supported_versions=holdings.supported_versions,
        replay={entry["jti"]: entry["at"] for entry in extra.get("replay", [])},  # type: ignore[union-attr]
        last_check_in=dict(extra.get("last_check_in", {})),  # type: ignore[call-overload]
        check_ins=held,
        over_limit=lambda address: params.CHECK_IN_INTERVAL_S if address == limited else 0,  # no vector gives the wait
        resolves_badly=lambda endpoint: False,  # no vector models where a name resolves (SB-5502)
        new_id=_id_source(str(vector.get("id"))),
        last_fault_report=dict(extra.get("last_fault_report", {})),  # type: ignore[call-overload]
    )


def _refused(handled: CheckInHandled, problem: dict, claims: dict | None) -> dict:
    """The record of a refused check-in: the problem the client sent, the step in its row, any alert it raised."""
    response = handled.response
    if problem.get("status") != response.status:
        raise ValueError(f"the problem says {problem.get('status')}, the HTTP status is {response.status}")
    code = str(problem.get("type", ""))[len(_PROBLEM_PREFIX):]
    outcome = {
        "outcome": "refused",
        "status": response.status,
        "code": code,
        "class": codes.ERROR_CODES[code][1],
        "signed": claims is not None,
        "retry_after": "Retry-After" in response.headers,
        "step": handled.row.get("step"),
    }
    if "Retry-After" in response.headers:
        outcome["retry_after_s"] = int(response.headers["Retry-After"])
    for key in ("versions", "time"):
        if key in problem:
            outcome[key] = problem[key]
    if claims is not None and "relied_on" in claims:
        outcome["relied_on"] = claims["relied_on"]
    for alert in handled.alerts:
        if alert["code"] == "no-anchors":  # the vectors name this alert by the state's code (SB-5504)
            outcome["alert"] = {"code": alert["state"], "unverified": alert["unverified"]}
    return outcome


def _fault_report(to: str, report: str) -> dict:
    """A fault report owed, as the vectors name it: its code, where it goes, and its endpoints as it names them."""
    claims = jose.parse(report).claims
    found = {"code": claims["code"], "to": to}
    if "endpoints" in claims:
        found["endpoints"] = list(claims["endpoints"])
    return found


def _accepted(handled: CheckInHandled, claims: dict, expected: dict) -> dict:
    """The record of an accepted check-in: the receipt the client sent, its row, and the reports it owes. The
    receipt's operators are given whole, as `operator_entries`, only where the vector states them (SB-0565)."""
    allowed: list = handled.row["allowed_by"]  # type: ignore[assignment]
    stated = expected.get("receipt")
    entries = {"operator_entries": list(claims.get("operators", []))} if isinstance(stated, dict) and "operator_entries" in stated else {}
    return {
        "outcome": "accepted",
        "status": handled.response.status,
        "check_out": handled.row["check_out"],
        "receipt": {
            "lease_until": claims["lease_until"],
            "operators": [operator["id"] for operator in claims.get("operators", [])],
            "versions": claims["versions"],
        }
        | entries,
        "allowed_by": [{"issuer": copy["issuer"], "seq": copy["seq"]} for copy in allowed],
        "unauthorized": handled.row["unauthorized"],
        "fault_reports": [_fault_report(owed.to, owed.report) for owed in handled.fault_reports],
    }


def run_check_in(vector: dict, holdings: Holdings, root: Path) -> Ran:
    """A check-in, or a check-out, arrives at the data client of the context."""
    given = vector["input"]
    request = HttpRequest(
        given["method"], given["path"], given["content_type"], given["remote_address"], given["body"].encode("utf-8")
    )
    state = _client_state(vector, holdings, root)
    handled = check_in(state, request, holdings.now)
    response = handled.response
    reports = tuple(owed.report for owed in handled.fault_reports)
    recorded = {"jti_recorded": jti_recorded(state.replay, request.body)}
    if response.content_type != JOSE:
        return Ran(_refused(handled, json.loads(response.body.decode("utf-8")), None) | recorded, (response.body, *reports))
    message = response.body.decode("ascii")
    claims = jose.parse(message).claims
    if response.status == 200:
        return Ran(_accepted(handled, claims, vector["expected"]) | recorded, (message, *reports))
    return Ran(_refused(handled, claims["problem"], claims) | recorded, (message, *reports))


def _ois_state(vector: dict, holdings: Holdings, root: Path, own_id: str, fleet: Fleet) -> OisState:
    """What the OIS holds and keeps for its check-ins; it keeps nothing of its requests here."""
    key, x5c = own_key(own_id, root)
    return OisState(
        own_id=own_id,
        key=key,
        x5c=x5c,
        trust=Trust(holdings),
        fleet=fleet,
        receipts={},
        replay={},
        last_accepted={},
        over_limit=lambda address: 0,
        first_verified={},
        supported_versions=holdings.supported_versions,
        new_id=_id_source(str(vector.get("id"))),
    )


def run_receipt(vector: dict, holdings: Holdings, root: Path) -> Ran:
    """The response to a check-in the OIS sent comes back: a receipt, or a signed error in its place.

    The context names no OIS: it is the issuer of the check-in sent.
    """
    given = vector["input"]
    answer = given["response"]
    own_id = jose.parse(given["request"]).claims["iss"]
    state = _ois_state(vector, holdings, root, own_id, Fleet((), (), ()))
    response = HttpResponse(answer["status"], {}, answer["content_type"], answer["body"].encode("utf-8"))
    checked = check_receipt(state, given["request"], given["answered_from"], response, holdings.now)
    outcome: dict = {"outcome": checked.outcome}
    if checked.code is not None:
        outcome["code"] = checked.code
    if checked.report is None:
        return Ran(outcome)
    outcome["fault_report"] = _fault_report(checked.report.to, checked.report.report)
    return Ran(outcome, (checked.report.report,))


def run_check_in_plan(vector: dict, holdings: Holdings, root: Path) -> Ran:
    """The check-ins and the check-outs the OIS of the context owes, each also written as the message it sends.

    The order of a check-in's addresses and operators is set by no requirement: the comparison treats them as sets.
    """
    extra = holdings.extra
    own_id: str = extra["ois"]  # type: ignore[assignment]
    state = _ois_state(vector, holdings, root, own_id, _fleet(vector, root))
    check_ins, check_outs = owed(state, extra.get("checked_in", []), holdings.now)  # type: ignore[arg-type]
    certificates = [_text(vector, root, path) for path in extra.get("compliance", [])]  # type: ignore[union-attr]
    contacts = {"operations": "mailto:operations@ois.example.test", "security": "mailto:security@ois.example.test"}
    sent = [
        build_check_in(state, one, ["https://ois.example.test"], contacts, certificates, holdings.now)
        for one in check_ins
        if one.version is not None
    ]
    sent += [build_check_out(state, client, holdings.now) for client in check_outs]
    outcome = {
        "outcome": "plan",
        "check_ins": [
            {
                "client": one.client,
                "addresses": list(one.addresses),
                "operators": list(one.operators),
                "compliance": one.compliance,
                "version": one.version,
            }
            for one in check_ins
        ],
        "check_outs": list(check_outs),
    }
    return Ran(outcome, tuple(sent))


HANDLERS[("client", "check-in")] = run_check_in
HANDLERS[("ois", "receipt")] = run_receipt
HANDLERS[("ois", "check-in-plan")] = run_check_in_plan
