"""The check-in on the data client's side (SB-0550 to SB-0585): the seven steps, then the receipt or the refusal."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone

from .. import jose, pki
from ..http import JOSE, HttpRequest, HttpResponse
from ..ois import errors
from ..ois.errors import Refused
from ..relied import Consulted
from ..trust import Listing, Trust
from . import policy, receipt, steps
from .steps import CheckIn
from .state import CheckInHandled, ClientState


@dataclass(frozen=True)
class _Known:
    """A check-in whose certificate and signature validated, with the lists naming the client and how it fares."""

    check_in: CheckIn
    listings: tuple[Listing, ...]  # none for a check-out, which no list is consulted for (SB-0578)
    passed: tuple[pki.Checked | None, ...]  # the certificate check in each list's terms, None where it fails


def _time(seconds: int) -> str:
    """SB-1205: a log time, RFC 3339 in UTC."""
    return datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _uncounted(refusal: Refused, request: HttpRequest, alerts: Sequence[Mapping[str, object]]) -> dict[str, object]:
    """SB-0922, SB-5504: a refusal before the signature validates is counted per address and reason, not logged,
    but for a sender whose state the client holds no anchors for: that one is logged, its state's code unverified."""
    row: dict[str, object] = {"step": refusal.gate, "address": request.remote_address, "code": refusal.code}
    for alert in alerts:
        row |= {"state": alert["state"], "unverified": True}
    return row


def _row(known: _Known, response: HttpResponse, now: int, verdicts: Sequence[policy.Verdict]) -> dict[str, object]:
    """SB-1207: what the client keeps of a check-in whose signature validated, accepted or refused."""
    check_in = known.check_in
    row: dict[str, object] = {
        "time": _time(now),
        "ois": check_in.issuer,
        "check_in": check_in.binding,
        "check_out": check_in.check_out,
        "certificate": jose.sha256_b64url(check_in.signed.x5c[0]),
        "status": response.status,
        "allowed_by": policy.allowed_by(verdicts),
        "unauthorized": policy.marked(verdicts),
        "not_allowed": [
            {"issuer": found.listing.source.issuer, "seq": found.listing.source.seq, "why": found.refused}
            for found in verdicts
            if not found.allows
        ],
        "compliance": [
            {"authority": found.listing.authority, "counts": judged.counts, "why": list(judged.reasons)}
            for found in verdicts
            for judged in found.judged
        ],
    }
    if response.content_type == JOSE:
        row["response"] = jose.sha256_b64url(response.body)
    return row


def _authenticate(
    state: ClientState, trust: Trust, request: HttpRequest, alerts: list[Mapping[str, object]], now: int
) -> _Known:
    """Steps 1 to 4 (SB-0562): any refusal here is unsigned, since the client does not yet know who checks in."""
    steps.size_and_rate(state, request)
    check_in = steps.read(state, request, now)
    listings = () if check_in.check_out else trust.listings(state.own_id)
    alerts += steps.missing_anchors(trust, check_in.issuer)  # SB-5504: the certificate check then fails
    passed = steps.certificate(trust, check_in, listings)
    steps.signature(check_in)
    return _Known(check_in, listings, passed)


def _later_steps(
    state: ClientState, trust: Trust, known: _Known, seen: Consulted, now: int
) -> tuple[tuple[policy.Verdict, ...], Refused | None]:
    """Steps 5 to 7 (SB-0560, SB-5502, SB-0431, SB-0561), which a check-out skips (SB-0578): the first refusal.

    Where an endpoint resolves is tested between the signature and the per-OIS limit (SB-5502). The check-in's `jti`
    is recorded once it passes that limit, whatever the client then answers (SB-0151); a check-out's, once its
    signature has validated.
    """
    check_in = known.check_in
    if check_in.check_out:
        state.replay[check_in.jti] = now
        return (), None
    try:
        steps.resolution(state, check_in)
        steps.rate(state, check_in, now)
    except Refused as refused:
        return (), refused
    state.replay[check_in.jti] = now
    verdicts = policy.verdicts(trust, check_in, known.listings, known.passed, seen)
    refused = policy.refusal(verdicts)
    if refused is None and receipt.usable_version(state, check_in, now) is None:  # SB-0561, SB-0926
        refused = Refused(7, "unsupported-version", signed=True, versions=state.manifest)
    return verdicts, refused


def _accept(state: ClientState, known: _Known, verdicts: Sequence[policy.Verdict], now: int) -> CheckInHandled:
    """SB-0563, SB-0565, SB-0569, SB-0579, SB-0580: the alerts, the report owed, the receipt and the record."""
    check_in = known.check_in
    alerts: list[Mapping[str, object]] = []
    owed = []
    if not check_in.check_out:
        alerts += receipt.claimed_twice(state, check_in, now)
        alert, report = receipt.endpoints_changed(state, check_in, now)
        alerts += [alert] if alert is not None else []
        owed += [report] if report is not None else []
    response = receipt.receipt(state, check_in, now)
    receipt.record(state, check_in, response, now)
    return CheckInHandled(response, _row(known, response, now, verdicts), tuple(alerts), tuple(owed))


def check_in(state: ClientState, request: HttpRequest, now: int) -> CheckInHandled:
    """SB-0550 to SB-0585: answer a check-in or a check-out with a receipt, or refuse it; `state` is updated."""
    trust = state.trust.at(now)
    alerts: list[Mapping[str, object]] = []
    try:
        known = _authenticate(state, trust, request, alerts, now)
    except Refused as refusal:
        return CheckInHandled(errors.unsigned(refusal), _uncounted(refusal, request, alerts), tuple(alerts), ())
    seen = Consulted()
    seen.listings(known.listings)
    seen.certificate([checked for checked in known.passed if checked is not None])
    verdicts, refusal = _later_steps(state, trust, known, seen, now)
    if refusal is None:
        return _accept(state, known, verdicts, now)
    if refusal.signed:  # SB-0562: signed once the certificate and signature have validated, but a 429
        binding = known.check_in.binding
        response = errors.signed(refusal, state, known.check_in.issuer, binding, seen.relied_on(), now)
    else:
        response = errors.unsigned(refusal)
    row = _row(known, response, now, verdicts) | {"step": refusal.gate, "code": refusal.code}
    return CheckInHandled(response, row, (), ())
