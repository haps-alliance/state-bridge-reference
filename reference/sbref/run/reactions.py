"""What a sender does after a refusal or no answer, by the class of the error (SB-0549, SB-0909, SB-0916 to SB-0920),
and the fault reports it owes (SB-0930, SB-0933, SB-0937, SB-0939, SB-0940).

Shared by the OIS's check-in duty and by the data client's cycles. Every step takes `now` and reads no clock.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .. import faults, jose
from ..http import JOSE, HttpResponse
from .transport import Failure

RETRY_S = 60.0  # P-21: one minute between tries of a check-in
_UNSTABLE = ("jti", "iat", "exp", "lease_until", "cycle_id")  # SB-0919: what may change in "the same" message
_RECEIPT_TYP = "sb-fault-report-receipt+jwt"


def log_time(now: float) -> str:
    """SB-0836, SB-1205: a log time, RFC 3339 in UTC."""
    return datetime.fromtimestamp(int(now), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Notes:
    """What a step tells its caller: alerts for the team, and rows for the log, as plain data (SB-0836)."""

    alerts: list[dict[str, object]] = field(default_factory=list)
    rows: list[dict[str, object]] = field(default_factory=list)

    def alert(self, now: float, code: str, /, **detail: object) -> None:
        self.alerts.append({"time": log_time(now), **detail, "code": code})

    def row(self, now: float, event: str, /, **detail: object) -> None:
        self.rows.append({"time": log_time(now), **detail, "event": event})

    def extend(self, other: Notes) -> None:
        self.alerts += other.alerts
        self.rows += other.rows


def fingerprint(message: str) -> str:
    """SB-0919: a message by its claims apart from `jti`, `iat`, `exp`, `lease_until` and the cycle ID (SB-0603): two
    messages with the same fingerprint are the same message sent again."""
    claims = {k: v for k, v in jose.parse(message).claims.items() if k not in _UNSTABLE}
    return json.dumps(claims, sort_keys=True, separators=(",", ":"))


def retry_after(response: HttpResponse, problem: Mapping[str, object] | None = None) -> float | None:
    """SB-0909, SB-0908: the wait a refusal asks for: the `retry_after` of a signed error over the `Retry-After`
    header, whole seconds."""
    if problem is not None and isinstance(problem.get("retry_after"), (int, float)):
        return float(problem["retry_after"])  # type: ignore[arg-type]
    header = response.headers.get("Retry-After")
    try:
        return float(header) if header is not None else None
    except ValueError:
        return None


def credentials_of(message: str) -> str:
    """SB-0920: what a query carries as credentials, or a check-in as compliance certificates."""
    claims = jose.parse(message).claims
    return json.dumps(claims.get("authorizations", claims.get("credentials")), sort_keys=True)


@dataclass(frozen=True)
class Blocked:
    """A refusal of class Fix or Stop that keeps a message from being sent again (SB-0919, SB-0920)."""

    since: float
    cls: str
    fingerprint: str
    credentials: str


class Blocks:
    # READING R1-15: after a Fix, the same message waits for the next refresh and a changed one may go; after a Stop, the
    # same waits for the refresh, and a query may go with other credentials (SB-0919, SB-0920); a check-in has no such way.
    """The messages a receiver has refused for good, by key (a kind of message and its receiver).

    `refreshed_since(t, now)` says whether a list refresh has been applied after `t`: a Stop or a Fix is lifted by
    the next hourly refresh, and a Fix also by a message that is no longer the same (SB-0919), a Stop of a query
    by a new credential, which changes the message (SB-0920).
    """

    def __init__(self, refreshed_since: Callable[[float, float], bool]) -> None:
        self._refreshed = refreshed_since
        self._held: dict[tuple, Blocked] = {}

    def block(self, key: tuple, cls: str, since: float, message: str) -> None:
        self._held[key] = Blocked(since, cls, fingerprint(message), credentials_of(message))

    def lifted(self, key: tuple, now: float, message: str | None = None, new_credential: bool = False) -> bool:
        """Whether a message under this key may be sent now: nothing blocks it, or the next refresh has come, or
        the message to send is no longer the one a Fix refused, or, when `new_credential` counts (a query), it
        carries credentials other than the ones a Stop refused."""
        held = self._held.get(key)
        if held is None:
            return True
        if self._refreshed(held.since, now):
            del self._held[key]
            return True
        if message is not None:
            changed = held.cls == "fix" and fingerprint(message) != held.fingerprint
            renewed = held.cls == "stop" and new_credential and credentials_of(message) != held.credentials
            if changed or renewed:
                del self._held[key]
                return True
        return False

    def get(self, key: tuple) -> Blocked | None:
        return self._held.get(key)

    def clear(self, key: tuple) -> None:
        self._held.pop(key, None)


class Outbox:
    """The fault reports a participant owes: at most one a minute to any one receiver, an `endpoints-changed` one
    included, never resent (SB-0933, SB-0940)."""

    def __init__(self) -> None:
        self._queue: list[faults.OwedReport] = []
        self._last: dict[str, float] = {}

    def add(self, owed: faults.OwedReport) -> None:
        self._queue.append(owed)

    def __len__(self) -> int:
        return len(self._queue)

    def due(self, now: float) -> list[faults.OwedReport]:
        """The reports to send now: the first waiting for each receiver whose last was sent a minute ago or more."""
        found: list[faults.OwedReport] = []
        kept: list[faults.OwedReport] = []
        taken: set[str] = set()
        for owed in self._queue:
            receiver = jose.parse(owed.report).claims["aud"]
            last = self._last.get(receiver)
            if receiver in taken or (last is not None and now - last < RETRY_S):
                kept.append(owed)
                continue
            self._last[receiver] = now
            taken.add(receiver)
            found.append(owed)
        self._queue = kept
        return found

    def sent(self, owed: faults.OwedReport, result: HttpResponse | Failure, now: float) -> Notes:
        """SB-0937, SB-0939: the result of sending a report: a report refused or left without a receipt is logged
        and alerted, never sent again; a receipt that fails its checks is discarded and logged."""
        notes = Notes()
        claims = jose.parse(owed.report).claims
        base = {"to": owed.to, "code": claims["code"], "receiver": claims["aud"], "about": claims["message"]}
        if isinstance(result, Failure):
            notes.row(now, "fault-report-failed", detail=result.detail, **base)
            notes.alert(now, "fault-report-unanswered", **base)
            return notes
        if result.status != 202:
            notes.row(now, "fault-report-refused", status=result.status, **base)
            notes.alert(now, "fault-report-refused", status=result.status, **base)
            return notes
        if not _receipt_ok(owed.report, result):
            notes.row(now, "fault-report-receipt-discarded", **base)  # SB-0939: logged, no report about it
            return notes
        notes.row(now, "fault-report-sent", status=202, **base)
        return notes


def _receipt_ok(sent: str, response: HttpResponse) -> bool:
    """SB-0939: the receipt of a fault report: its typ, its binding to the report, its audience and its signature."""
    # READING R1-12: the core has no check of a fault report's receipt; this one holds it to SB-0152's order as far as the
    # signature, and does not run the certificate path.
    if response.content_type != JOSE:
        return False
    try:
        signed = jose.parse(response.body.decode("ascii"))
        report = jose.parse(sent)
    except (UnicodeDecodeError, jose.Malformed):
        return False
    binding = {"jti": report.claims["jti"], "sha256": jose.sha256_b64url(sent.encode("ascii"))}
    return (
        signed.header.get("typ") == _RECEIPT_TYP
        and signed.claims.get("request") == binding
        and signed.claims.get("aud") == report.claims["iss"]
        and signed.claims.get("iss") == report.claims["aud"]
        and jose.thumbprint_ok(signed)
        and jose.signature_ok(signed)
    )
