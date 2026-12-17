"""Fault reports (section 9, SB-0930 to SB-0942): the report a receiver owes about an answer, a receipt or a
check-in, with the address it goes to; and the report received, by an OIS or by a data client, checked as a query
is up to its signature and answered with a signed receipt."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from . import jose, params, pki
from .http import JOSE, HttpRequest, HttpResponse
from .ois import errors, gates, rows
from .ois.errors import Refused
from .ois.state import Handled, OisState
from .state import Signer
from .trust import Trust

if TYPE_CHECKING:
    from .client.state import ClientState

FAULT_TYP = "sb-fault-report+jwt"
RECEIPT_TYP = "sb-fault-report-receipt+jwt"
FAULT_PATH = "/statebridge/v0/fault-reports"  # SB-0122, SB-0932

_SCHEMA = "messages/fault-report.json"


@dataclass(frozen=True)
class OwedReport:
    """A signed fault report and the address it goes to; when it is sent is the sender's to time (SB-0933)."""

    to: str
    report: str  # a compact JWS of typ sb-fault-report+jwt (SB-0931)


@dataclass(frozen=True)
class Report(gates.Message):
    """A fault report as its receiver read it, nothing verified yet."""

    code: str  # as given: one of section 9's, or one of its form that the receiver does not know (SB-0942)
    about: Mapping[str, str]  # the message it reports, by `jti` and SHA-256


def address(base: str) -> str:
    """SB-0122, SB-0932: the fault-reports address under a base."""
    return base.rstrip("/") + FAULT_PATH


def build_fault_report(
    sender: Signer,
    receiver: str,
    about: Mapping[str, str],
    code: str,
    now: int,
    *,
    endpoints: Sequence[str] | None = None,
    detail: str | None = None,
) -> str:
    """SB-0930, SB-0931: a signed fault report naming a message by its `jti` and SHA-256, with one code."""
    claims: dict[str, object] = {
        "iss": sender.own_id,
        "aud": receiver,
        "iat": now,
        "jti": sender.new_id(),
        "sb_ver": {"core": params.SPEC_CORE},
        "message": dict(about),
        "code": code,
    }
    if detail is not None:
        claims["detail"] = detail
    if endpoints is not None:
        claims["endpoints"] = list(endpoints)
    return jose.sign(claims, FAULT_TYP, sender.key, sender.x5c)


# A fault report received


def _read(state: OisState | ClientState, request: HttpRequest, now: int) -> Report:
    """SB-0934: the report read as gate 2 reads a query, in the order of SB-0624: its format, its version, its
    claims, its audience, its time, then the replay lookup. Its code is checked by its form alone (SB-0942)."""
    signed = gates.opened(state, request, FAULT_TYP, _SCHEMA, now)
    claims = signed.claims
    gates.unreplayed(state, claims["jti"], now)
    return Report(signed.raw, signed, claims["iss"], claims["jti"], claims["code"], dict(claims["message"]))


def _checked_in(state: ClientState, report: Report) -> None:
    """SB-0941: a data client takes a fault report only from an OIS it holds a check-in from, tested where gate 3
    tests a request's sender."""
    if not state.check_ins.get(report.issuer):
        raise Refused(3, "unauthenticated")


def _ois_certificate(trust: Trust, report: Report, now: int) -> None:
    """SB-0934, SB-0257, SB-0258, SB-0137: an OIS's certificate, held to the anchors of the state its ID names."""
    holdings = trust.holdings
    demands = pki.Demands(issuer=report.issuer, anchors=pki.anchors_for_participant(holdings, report.issuer))
    if not jose.thumbprint_ok(report.signed):
        raise Refused(4, "unauthenticated")
    if not pki.check(report.signed.x5c, demands, trust.crls, holdings.profile, now).ok:
        raise Refused(4, "unauthenticated")


def _authenticate(state: OisState | ClientState, trust: Trust, request: HttpRequest, now: int) -> Report:
    """SB-0934, SB-0900: the checks of a query up to its signature; any refusal here is unsigned.

    An OIS finds the sender on the lists it holds and holds its certificate to one listing's terms, as for a
    query (SB-0640, SB-0641); a data client finds it among the OISs it holds a check-in from (SB-0941).
    """
    gates.size_and_rate(state, request, params.SMALL_BODY_BYTES)
    report = _read(state, request, now)
    if isinstance(state, OisState):
        gates.certificate(trust, report, gates.listed(trust, report))
    else:
        _checked_in(state, report)
        _ois_certificate(trust, report, now)
    gates.signature(report)
    return report


def _paced(state: OisState | ClientState, report: Report, now: int) -> None:
    """SB-0935: one fault report a minute (P-41) from one sender, counted from the last one accepted from it,
    once the signature has validated; refused unsigned, as every 429 is (SB-0908)."""
    previous = state.last_fault_report.get(report.issuer)
    if previous is not None and now - previous < params.FAULT_REPORT_INTERVAL_S:
        raise Refused(6, "rate-limited", retry_after=max(1, previous + params.FAULT_REPORT_INTERVAL_S - now))


def _receipt(state: OisState | ClientState, report: Report, now: int) -> HttpResponse:
    """SB-0936: 202 and a signed receipt, bound to the report by its `jti` and SHA-256."""
    claims = {
        "iss": state.own_id,
        "aud": report.issuer,
        "iat": now,
        "jti": state.new_id(),
        "sb_ver": {"core": params.SPEC_CORE},
        "request": report.binding,
    }
    body = jose.sign(claims, RECEIPT_TYP, state.key, state.x5c)
    return HttpResponse(202, {}, JOSE, body.encode("ascii"))


def _kept(report: Report, response: HttpResponse, now: int) -> dict[str, object]:
    """SB-1203, SB-1209, SB-0942: the report kept in full, with its code as given and what answered it."""
    found: dict[str, object] = {
        "kind": "message",
        "direction": "received",
        "time": rows.log_time(now),
        "jws": report.raw,
        "verification": {"result": "valid"},
        "sender": report.issuer,
        "reported": report.code,
        "about": dict(report.about),
        "status": response.status,
    }
    if response.content_type == JOSE:
        found["receipt"] = response.body.decode("ascii")
    return found


def _alert(report: Report) -> dict[str, object]:
    """SB-0936: what the receiver's team is told of a fault report accepted."""
    alert = {"code": "fault-report", "sender": report.issuer, "reported": report.code, "about": dict(report.about)}
    for member in ("detail", "endpoints"):
        if member in report.signed.claims:
            alert[member] = report.signed.claims[member]
    return alert


def fault_report(state: OisState | ClientState, request: HttpRequest, now: int) -> Handled:
    """SB-0934 to SB-0936, SB-0941, SB-0942: check a fault report received and answer it with 202 and a signed
    receipt, or refuse it as a query is refused before its signature validates, or with a 429 past one a minute;
    `state` is updated."""
    trust = state.trust.at(now)
    try:
        report = _authenticate(state, trust, request, now)
    except Refused as refusal:
        return Handled(errors.unsigned(refusal), rows.uncounted(refusal.gate, request.remote_address, refusal.code))
    try:
        _paced(state, report, now)
    except Refused as refusal:
        response = errors.unsigned(refusal)
        return Handled(response, _kept(report, response, now) | {"gate": refusal.gate, "code": refusal.code})
    state.last_fault_report[report.issuer] = now
    state.replay[report.jti] = now  # SB-0151
    response = _receipt(state, report, now)
    return Handled(response, _kept(report, response, now), (_alert(report),))
