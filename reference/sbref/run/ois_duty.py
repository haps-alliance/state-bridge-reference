"""The OIS's check-in duty over time: first check-in, retry, renewal, renewal at once, check-out, each address in turn,
the fault report after a discarded receipt, and the reaction by class of error.

SB-0540, SB-0549, SB-0566, SB-0567, SB-0574 to SB-0577, SB-0918 to SB-0920, SB-1120, SB-5501. The core decides what is
owed (`owed`), writes the messages and judges the receipts; this module decides when to send, to which address, and
what to do with what comes back. A pure step: `plan(now)` says what to send, `apply(send, result, now)` takes the
result.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field

from .. import codes, jose, params
from ..http import JOSE, HttpResponse
from ..ois import checkin
from ..ois.checkin import Owed
from ..ois.state import OisState
from .reactions import RETRY_S, Blocks, Notes, Outbox, retry_after
from .store import Store
from .transport import Failure

RENEW_S = float(params.PARAMETERS["P-19"][0]) * 3600  # P-19: renew every 12 h
CHECK_IN, CHECK_OUT = "check-in", "check-out"
TIMEOUT_S = 10.0


@dataclass(frozen=True)
class Send:
    """A check-in or a check-out to post."""

    client: str
    url: str
    message: str
    kind: str  # "check-in" or "check-out"
    index: int  # which of the addresses it goes to


@dataclass
class Record:
    """What the OIS keeps of its check-in with one client (SB-0570, SB-0571)."""

    client: str
    accepted_iat: int | None = None  # the `iat` of the check-in whose receipt validated last
    lease_until: int | None = None
    operators: list[str] = field(default_factory=list)  # the operators that check-in named
    endpoints: list[str] = field(default_factory=list)
    addresses: list[str] = field(default_factory=list)  # the check-in addresses last known for the client
    last_ok: str | None = None  # SB-5501: the address whose receipt it last validated
    attempt: int = 0  # SB-0574: where the next try goes among the addresses, while none has answered well
    next_try: float = 0.0  # the earliest time of the next try (SB-0549)


class OisDuty:
    """The check-ins an OIS owes and sends, over time."""

    def __init__(
        self,
        state: OisState,
        endpoints: Sequence[str],
        contacts: Mapping[str, object],
        compliance: Sequence[str],
        store: Store,
        blocks: Blocks,
        outbox: Outbox,
    ) -> None:
        self._state = state
        self.endpoints = tuple(endpoints)
        self.contacts = dict(contacts)
        self.compliance = tuple(compliance)
        self._store = store
        self._blocks = blocks
        self._outbox = outbox
        self.records: dict[str, Record] = {}
        self._alerted: set[tuple] = set()
        for client, value in store.items("duty"):
            self.records[client] = Record(**value)  # type: ignore[arg-type]
        for client, value in store.items("receipts"):  # what the core keeps from a receipt (SB-0568, SB-0671, SB-5600)
            state.receipts[client] = tuple(value["operators"])  # type: ignore[index]
            state.receipt_times[client] = value["iat"]  # type: ignore[index]
            state.manifests[client] = tuple(value["manifest"])  # type: ignore[index]

    # What to send

    def _save(self, record: Record) -> None:
        self._store.put("duty", record.client, asdict(record))

    def _record(self, client: str) -> Record:
        if client not in self.records:
            self.records[client] = Record(client)
        return self.records[client]

    def _checked_in(self, now: float) -> list[str]:
        return [c for c, r in self.records.items() if r.lease_until is not None and r.lease_until > now]

    def _reason(self, owed: Owed, record: Record, now: float) -> str | None:
        """SB-0575, SB-0576: why a check-in is due now, or None."""
        # READING R1-11: an operator that is no longer inside the client's regions but is still answered for is dropped
        # at the next renewal; one the OIS no longer answers for at all is dropped at once (SB-0576).
        if record.lease_until is None or record.lease_until <= now or record.accepted_iat is None:
            return "first"
        if now >= record.accepted_iat + RENEW_S:
            return "renewal"  # SB-0575
        if sorted(record.endpoints) != sorted(self.endpoints):
            return "endpoints-changed"  # SB-0576, SB-0582, SB-1120
        if any(operator not in record.operators for operator in owed.operators):
            return "operator-entered"  # SB-0576
        answered = {picture.id for picture in self._state.fleet.operators}
        if any(operator not in owed.operators and operator not in answered for operator in record.operators):
            return "operator-dropped"  # SB-0576: it stops answering for an operator it named
        return None  # an operator that has only left the regions is dropped at the next renewal at the latest

    def _address(self, record: Record, addresses: Sequence[str]) -> int:
        """SB-0574, SB-5501: the address of the next try: the one whose receipt it last validated, else each in turn."""
        if record.last_ok in addresses:
            return list(addresses).index(record.last_ok)  # type: ignore[arg-type]
        return record.attempt % len(addresses)

    def plan(self, now: float) -> tuple[list[Send], Notes]:
        """What to post now (SB-0540 to SB-0549, SB-0574 to SB-0577), the retry and the block of a refusal respected,
        and the alerts for the OIS's own team that planning raises."""
        at = int(now)
        notes = Notes()
        owed_now, outs = checkin.owed(self._state, self._checked_in(now), at)
        sends: list[Send] = []
        for owed in owed_now:
            record = self._record(owed.client)
            record.addresses = list(owed.addresses)
            if owed.alert is not None and (owed.client, owed.alert) not in self._alerted:
                self._alerted.add((owed.client, owed.alert))
                notes.alert(now, "no-common-version", client=owed.client, detail=owed.alert)
            reason = self._reason(owed, record, now)
            if reason is None or now < record.next_try or owed.version is None:
                continue
            index = self._address(record, owed.addresses)
            message = checkin.build_check_in(self._state, owed, self.endpoints, self.contacts, self.compliance, at)
            if not self._blocks.lifted((CHECK_IN, owed.client), now, message):
                continue
            sends.append(Send(owed.client, owed.addresses[index], message, CHECK_IN, index))
        for client in outs:
            record = self._record(client)
            address = record.last_ok or (record.addresses[0] if record.addresses else None)
            if address is None or now < record.next_try:
                continue
            message = checkin.build_check_out(self._state, client, at)
            if self._blocks.lifted((CHECK_OUT, client), now, message):
                sends.append(Send(client, address, message, CHECK_OUT, 0))
        return sends, notes

    # What comes of it

    def _keep_in_full(self, send: Send, result: HttpResponse | Failure, now: float) -> None:
        """SB-0571: each check-in sent and each receipt received, in full."""
        answer: dict[str, object]
        if isinstance(result, Failure):
            answer = {"failure": result.detail}
        else:
            answer = {"status": result.status, "content_type": result.content_type, "body": result.body.decode("utf-8", "replace")}
        self._store.append("checkins", {"time": now, "client": send.client, "to": send.url, "kind": send.kind, "sent": send.message, "answer": answer})

    def _retry(self, record: Record, send: Send, now: float, wait: float = RETRY_S) -> None:
        """SB-0549: another try, a minute later or when a `Retry-After` gives, whichever is longer; each address in
        turn (SB-0574): the next try goes to the next address."""
        # READING R1-5: SB-0574 (each address in turn) and SB-0549 (a minute between tries) are read together: each try
        # is one address, and the next try, at the next address, comes a minute later, never at once.
        record.next_try = now + max(RETRY_S, wait)
        record.attempt = send.index + 1
        record.last_ok = None if record.last_ok == send.url else record.last_ok  # SB-5501: that address failed

    def apply(self, send: Send, result: HttpResponse | Failure, now: float) -> Notes:
        """Take the result of a post: a receipt, a refusal, an answer to discard, or none (SB-0549, SB-0566, SB-0567)."""
        notes = Notes()
        record = self._record(send.client)
        self._keep_in_full(send, result, now)
        base = {"client": send.client, "to": send.url, "kind": send.kind}
        if isinstance(result, Failure):  # no answer
            notes.row(now, "check-in-failed", failure=result.detail, **base)
            self._retry(record, send, now)
            if len(record.addresses) > 1:  # SB-0574: it tries the next address, and alerts its team
                notes.alert(now, "check-in-address-failed", failure=result.detail, **base)
            self._save(record)
            return notes
        checked = checkin.check_receipt(self._state, send.message, send.url, result, int(now))
        if checked.outcome == checkin.DISCARDED:  # SB-0549, SB-0567
            notes.row(now, "receipt-discarded", reason=checked.reason, **base)
            self._retry(record, send, now)
            if checked.report is not None:
                self._outbox.add(checked.report)
            self._save(record)
            return notes
        if checked.code is not None:  # a refusal, signed and accepted or unsigned
            self._refused(record, send, result, checked, now, notes)
            self._save(record)
            return notes
        self._accepted(record, send, now, notes)
        self._save(record)
        return notes

    def _refused(self, record: Record, send: Send, response: HttpResponse, checked, now: float, notes: Notes) -> None:  # noqa: ANN001
        """SB-0549, SB-0916 to SB-0920: act on a refusal by its class."""
        code = checked.code
        problem = None
        if response.content_type == JOSE:
            problem = jose.parse(response.body.decode("ascii")).claims.get("problem")
        cls = codes.error_class(code, response.status)
        notes.row(now, "check-in-refused", code=code, status=response.status, cls=cls, **{"client": send.client, "to": send.url, "kind": send.kind})
        if cls == codes.WAIT:
            self._retry(record, send, now, retry_after(response, problem) or 0.0)
            return
        notes.alert(now, "check-in-refused", code=code, cls=cls, client=send.client, to=send.url)  # SB-0919, SB-0920
        self._blocks.block((send.kind, send.client), cls or codes.FIX, now, send.message)
        record.next_try = now + RETRY_S

    def _accepted(self, record: Record, send: Send, now: float, notes: Notes) -> None:
        """SB-0564, SB-0568, SB-0575: a receipt that validated."""
        claims = jose.parse(send.message).claims
        notes.row(now, "receipt-accepted", client=send.client, to=send.url, kind=send.kind)
        self._blocks.clear((send.kind, send.client))
        if send.kind == CHECK_OUT:  # SB-0577: one check-out, then nothing
            self.records.pop(send.client, None)
            self._store.delete("duty", send.client)
            self._store.delete("receipts", send.client)
            self._state.receipts.pop(send.client, None)
            return
        self._store.put("receipts", send.client, {
            "operators": list(self._state.receipts.get(send.client, ())),
            "iat": self._state.receipt_times.get(send.client),
            "manifest": [dict(entry) for entry in self._state.manifests.get(send.client, ())],
        })  # fmt: skip
        record.accepted_iat = claims["iat"]
        record.lease_until = claims["lease_until"]
        record.operators = [entry["id"] for entry in claims["operators"]]
        record.endpoints = list(claims["endpoints"])
        record.last_ok = send.url
        record.attempt = send.index
        record.next_try = 0.0
        json.dumps(asdict(record))  # the record stays plain data
