"""The data client's checks of what comes back for a query (sections 6, 7 and 9): an area answer, an identification
answer, or an error in their place.

The checks run in the order of SB-5616, and the first that fails names the fault report the client owes the OIS
that checked in: the message expected, the signature, the signer, the binding, then the content. An answer that
fails one of the first four is discarded whole; one whose content fails in part is kept, less each flight,
cooperative zone or result dropped as an anomaly.
"""

from __future__ import annotations

import dataclasses
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from .. import authz, faults, jose, payloads
from ..http import HttpResponse
from ..ois import selection
from ..ois.answer import ANSWER_TYP
from ..ois.id_query import ID_ANSWER_TYP, IDENTIFIED
from ..trust import LIST_KINDS, Listing, Trust
from . import received, rerun
from .received import Exchange, Failed
from .state import ClientState

ACCEPTED, DISCARDED = "accepted", "discarded"
WHOLE, IN_PART, UNANSWERED = "whole", "in-part", "no"

_AREA_SCHEMA = "messages/area-response.json"
_ID_SCHEMA = "messages/id-response.json"
_STATEMENT, _CLIENTS, _ENTITY_CLIENTS, _REVOCATIONS = LIST_KINDS
# Each member of `relied_on` that names lists, with the kinds of list it can name.
_RELIED = (
    ("authority_statements", (_STATEMENT,)),
    ("client_lists", (_CLIENTS, _ENTITY_CLIENTS)),
    ("revocation_lists", (_REVOCATIONS,)),
)
_EXPLAINABLE = (rerun.AREA, rerun.DROPPED)  # SB-5620: what a newer copy of a list can explain
# Where the payloads sit in an answer's claims: the member that lists them, and each entry's member that holds one.
_AREA_PAYLOADS = {"flights": "position", "cooperative_zones": "zone"}
_ID_PAYLOADS = {"results": "identification"}


@dataclass(frozen=True)
class Kept:
    """What the client keeps of an answer it accepts."""

    flights: tuple[tuple[payloads.Position, tuple[str, ...]], ...] = ()  # each with its credential tags
    areas: tuple[tuple[payloads.CooperativeZone, bool], ...] = ()  # each with whether it extends beyond
    results: tuple[Mapping[str, object], ...] = ()  # the results of an identification answer, as given
    dropped: tuple[Mapping[str, object], ...] = ()  # SB-0925: each region or item dropped, its reason as given
    rejected: tuple[Mapping[str, object], ...] = ()  # SB-0924: each authorization rejected, its sub-reason as given
    warnings: tuple[Mapping[str, object], ...] = ()  # SB-0923, SB-5602: every warning, known or not, as given


@dataclass(frozen=True)
class AnswerChecked:
    """What became of the response to a query."""

    outcome: str  # "accepted": an answer, or an error taken for what it is; "discarded"
    kept: Kept
    anomalies: tuple[Mapping[str, object], ...]  # each naming the flight, the cooperative zone or the request item
    fault_report: faults.OwedReport | None  # the signed fault report the client owes, and where it goes (SB-0697)
    error: Mapping[str, object] | None  # an error received in place of an answer: code, status, class, signed
    stale_view: tuple[Mapping[str, object], ...]  # SB-5620: each list the client holds another copy of than named
    answered: str  # "whole", "in-part" (SB-0923) or "no": a refusal and a discarded response answer nothing
    reason: str | None = None  # for a discarded response: the first check it fails (SB-5616), for the client's log
    alerts: tuple[Mapping[str, object], ...] = ()  # for the client's own team (SB-5623)
    fetch: tuple[Mapping[str, object], ...] = ()  # SB-5620: each list, by issuer and kind, to fetch at once, since
    # the copy the answer names is newer than the one held


def _discarded(reason: str | None, report: faults.OwedReport | None = None) -> AnswerChecked:
    """SB-0815, SB-0938: a response discarded: nothing kept, the request unanswered."""
    return AnswerChecked(DISCARDED, Kept(), (), report, None, (), UNANSWERED, reason)


def _error_received(
    state: ClientState, trust: Trust, response: HttpResponse, asked: Exchange, now: int
) -> AnswerChecked | None:
    """SB-5615, SB-0152, SB-0916, SB-0917, SB-0938: an error received in place of an answer, taken for what it is
    or discarded, with no fault report either way; None for a response that is not an error."""
    try:
        if received.is_unsigned_error(response):
            error = received.unsigned_error(response)
        elif received.is_signed_error(response):
            error = received.signed_error(state, trust, response, asked, now)
        else:
            return None
    except Failed as failed:
        return _discarded(failed.code)
    return AnswerChecked(ACCEPTED, Kept(), (), None, error, (), UNANSWERED)


def _stale_view(trust: Trust, relied_on: Mapping[str, object]) -> tuple[dict[str, object], ...]:
    """SB-5620: each list the answer names of which the client holds another copy, newer or older, by issuer and
    kind, with the sequence number the answer names and the one held."""
    found = []
    for member, kinds in _RELIED:
        for named in relied_on.get(member, ()):  # type: ignore[attr-defined]
            for kind in kinds:
                held = trust.held(named["issuer"], kind)
                if held is not None and held.seq != named["seq"]:
                    found.append(
                        {"issuer": named["issuer"], "list": kind, "answer_seq": named["seq"], "held_seq": held.seq}
                    )
    return tuple(found)


def _unexplained(
    anomalies: Sequence[Mapping[str, object]], stale: Sequence[Mapping[str, object]], read: frozenset
) -> list[Mapping[str, object]]:
    """SB-5620: the anomalies a fault report is owed for: all but a flight or a cooperative zone outside the
    chains' shapes, and an item dropped that the chains would keep, when the client holds another copy than the
    answer names, newer or older, of a list its rerun of the chains read."""
    explains = any((entry["issuer"], entry["list"]) in read for entry in stale)
    return [found for found in anomalies if not (explains and found["reason"] in _EXPLAINABLE)]


def _detail(anomalies: Sequence[Mapping[str, object]]) -> str:
    """What the fault report says of the content: each anomaly, by what it names and why."""
    told = [", ".join(f"{key} {value}" for key, value in found.items() if key != "reason") for found in anomalies]
    text = "Dropped as anomalies: " + "; ".join(f"{what} ({found['reason']})" for what, found in zip(told, anomalies))
    return text[:2048]


def _level_alert(asked: Exchange, below: Sequence[Listing]) -> dict[str, object]:
    """SB-5623: what the client's own team is told: the OIS, and the states whose level its certificate does not meet."""
    return {"code": "level-not-met", "ois": asked.ois, "states": list(dict.fromkeys(one.state for one in below))}


def _warned(warnings: Sequence[Mapping[str, object]], code: str) -> tuple[Mapping[str, object], ...]:
    """The warnings of one code, each as given, less its code."""
    of_code = [warning for warning in warnings if warning["code"] == code]
    return tuple({key: value for key, value in warning.items() if key != "code"} for warning in of_code)


def _accepted(
    state: ClientState,
    trust: Trust,
    asked: Exchange,
    response: HttpResponse,
    claims: Mapping[str, object],
    kept: Kept,
    anomalies: Sequence[Mapping[str, object]],
    read: frozenset,
    signed: jose.Signed,
    now: int,
) -> AnswerChecked:
    """SB-0697, SB-0744, SB-5620, SB-5623, SB-0923 to SB-0925: an answer kept, less its anomalies: the fault report
    owed for those no newer list explains, else for a certificate below a list's level, the lists the client holds
    a newer copy of, and whether it answers in part."""
    warnings: Sequence[Mapping[str, object]] = claims["warnings"]  # type: ignore[assignment]
    stale = _stale_view(trust, claims["relied_on"])  # type: ignore[arg-type]
    reported = _unexplained(anomalies, stale, read)
    owed = received.report(state, asked, response, received.CONTENT, now, _detail(reported)) if reported else None
    below = received.below_level(state, trust, signed, asked)  # SB-5623: the answer is kept whatever its level
    alerts = (_level_alert(asked, below),) if below else ()
    if below and owed is None:  # SB-0933: one report about a message; a certificate reported later is not yet
        owed = received.level_report(state, asked, response, signed, below, now)
    kept = dataclasses.replace(
        kept,
        dropped=_warned(warnings, "region-dropped"),
        rejected=_warned(warnings, "credential-rejected"),
        warnings=tuple(warnings),
    )
    held = state.check_ins[asked.ois]
    held[-1] = dataclasses.replace(held[-1], last_used=asked.answered_from)  # SB-0580: used with success
    answered = IN_PART if warnings else WHOLE
    fetch = tuple({"issuer": entry["issuer"], "list": entry["list"]} for entry in stale if entry["answer_seq"] > entry["held_seq"])  # type: ignore[operator]
    return AnswerChecked(ACCEPTED, kept, tuple(anomalies), owed, None, stale, answered, alerts=alerts, fetch=fetch)


def _verified(
    state: ClientState,
    trust: Trust,
    asked: Exchange,
    response: HttpResponse,
    typ: str,
    schema: str,
    payloads_at: Mapping[str, str],
    now: int,
) -> jose.Signed:
    """SB-5615, SB-5621, SB-0690 to SB-0692, in the order of SB-5616: the answer expected, verified; a failure of a
    payload against its own schema is left for the content (SB-0695, SB-0742)."""

    def apart(path: tuple) -> bool:
        return len(path) >= 3 and payloads_at.get(path[0]) == path[2]

    signed = received.expected(state, response, typ, schema, 200, apart)
    received.authentic(state, trust, signed, asked, now)
    return signed


def check_area_answer(
    state: ClientState, request: str, response: HttpResponse, answered_from: str, now: int
) -> AnswerChecked:
    """SB-5615, SB-5616, SB-0690 to SB-0697, SB-5606, SB-5609 to SB-5611, SB-5620, and section 9 for an error: check
    what came back for an area query the client sent; `state` takes the positions kept (SB-0810)."""
    trust = state.trust.at(now)
    asked = received.exchange(state, request, answered_from)
    refusal = _error_received(state, trust, response, asked, now)
    if refusal is not None:
        return refusal
    try:
        signed = _verified(state, trust, asked, response, ANSWER_TYP, _AREA_SCHEMA, _AREA_PAYLOADS, now)
    except Failed as failed:
        return _discarded(failed.code, received.report(state, asked, response, failed.code, now))
    claims = signed.claims
    recorded = asked.held.operators  # type: ignore[union-attr]  # SB-0693: the check-in held is the receipt's
    found = rerun.area_answer(trust, state, asked.sent.claims, claims, recorded)
    positions = state.positions.setdefault(asked.ois, {})
    positions.update({position.flight: position for position, _tags in found.flights})
    kept = Kept(flights=found.flights, areas=found.areas)
    return _accepted(state, trust, asked, response, claims, kept, found.anomalies, found.read, signed, now)


def _one_result_each(asked: Mapping[str, object], results: Sequence[Mapping[str, object]]) -> None:
    """SB-0741: exactly one result for each ID asked, read by their IDs, in whatever order they come."""
    wanted = [("flight_id", flight) for flight in asked.get("flight_ids", ())]  # type: ignore[attr-defined]
    wanted += [("zone_id", area) for area in asked.get("zone_ids", ())]  # type: ignore[attr-defined]
    named = ("flight_id", "zone_id")
    given = [next((member, result[member]) for member in named if member in result) for result in results]
    if Counter(given) != Counter(wanted):
        raise Failed(received.CONTENT)


def _outside_limits(
    chains: Sequence[authz.Rebuilt], result: Mapping[str, object], operator: str, held: payloads.Position | None
) -> bool:
    """SB-0743: of the chains whose root credential the flight's result names, in every one the flight's operator
    is outside the operator limits or its held position is outside the vertical limits, both its altitudes
    (SB-0664); with no position held, the vertical limits are not checked."""
    named = selection.tagged(chains, result["credentials"])  # type: ignore[arg-type]
    altitudes = held.altitudes if held is not None else None

    def within(chain: authz.Rebuilt) -> bool:
        return all(selection.within_limits(grant, operator, altitudes) for grant in chain.grants)

    return not any(within(chain) for chain in named)


def _result_fails(
    result: Mapping[str, object],
    recorded: Sequence[str],
    accepted: frozenset[str],
    chains: Sequence[authz.Rebuilt],
    positions: Mapping[str, payloads.Position],
) -> str | None:
    """SB-0742, SB-0743: why an identified result is an anomaly, or None: its payload, its operator, its
    credential tags, then, for a flight, the limits of the chains that cover it."""
    try:
        identified = payloads.identification(result["identification"])
    except payloads.PayloadError:
        return rerun.PAYLOAD
    if identified.operator not in recorded:
        return rerun.OPERATOR
    if not set(result["credentials"]) <= accepted:  # type: ignore[call-overload]
        return rerun.CREDENTIALS
    if "flight_id" not in result:
        return None
    held = positions.get(result["flight_id"])  # type: ignore[arg-type]
    return rerun.AREA if _outside_limits(chains, result, identified.operator, held) else None


def _results(
    state: ClientState, asked: Exchange, claims: Mapping[str, object]
) -> tuple[list[Mapping[str, object]], list[Mapping[str, object]]]:
    """SB-0742, SB-0743: the results kept, and an anomaly for each identified result dropped."""
    accepted = frozenset(entry["jti"] for entry in claims["accepted"])  # type: ignore[attr-defined]
    rebuilt = authz.rebuild(asked.sent.claims["authorizations"], state.own_id)
    chains = [chain for chain in rebuilt if set(chain.jtis) <= accepted]
    recorded = asked.held.operators  # type: ignore[union-attr]
    positions = state.positions.get(asked.ois, {})
    kept: list[Mapping[str, object]] = []
    anomalies: list[Mapping[str, object]] = []
    for result in claims["results"]:  # type: ignore[attr-defined]
        why = _result_fails(result, recorded, accepted, chains, positions) if result["status"] == IDENTIFIED else None
        if why is None:
            kept.append(result)
        elif "flight_id" in result:
            anomalies.append({"flight": result["flight_id"], "reason": why})
        else:
            anomalies.append({"zone": result["zone_id"], "reason": why})
    return kept, anomalies


def check_id_answer(
    state: ClientState, request: str, response: HttpResponse, answered_from: str, now: int
) -> AnswerChecked:
    """SB-0740 to SB-0744, and section 9 for an error: check what came back for an identification query the client
    sent; the positions it holds from that OIS are read, never written."""
    trust = state.trust.at(now)
    asked = received.exchange(state, request, answered_from)
    refusal = _error_received(state, trust, response, asked, now)
    if refusal is not None:
        return refusal
    try:
        signed = _verified(state, trust, asked, response, ID_ANSWER_TYP, _ID_SCHEMA, _ID_PAYLOADS, now)
        claims = signed.claims
        _one_result_each(asked.sent.claims["query"], claims["results"])  # type: ignore[arg-type]
    except Failed as failed:
        return _discarded(failed.code, received.report(state, asked, response, failed.code, now))
    results, anomalies = _results(state, asked, claims)
    kept = Kept(results=tuple(results))
    return _accepted(state, trust, asked, response, claims, kept, anomalies, frozenset(), signed, now)
