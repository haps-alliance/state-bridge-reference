"""What a data client is given and what it keeps from one message to the next (sections 5, 6 and 7)."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric import ec

from .. import payloads
from ..faults import OwedReport
from ..http import HttpResponse
from ..trust import Trust


@dataclass(frozen=True)
class HeldCheckIn:
    """One check-in a data client holds from an OIS (SB-0569, SB-0572)."""

    endpoints: tuple[str, ...]  # in failover order (SB-0546)
    operators: tuple[str, ...] = ()
    lease_until: int | None = None  # brought forward by a check-out (SB-0579)
    last_used: str | None = None  # the endpoint last used with success, when one was (SB-0580)
    raw: str | None = None  # the check-in in full
    receipt: str | None = None  # the receipt sent for it, in full
    versions: tuple[Mapping[str, object], ...] | None = None  # the versions the check-in lists, when it is held in full
    certificate: str | None = None  # SHA-256 thumbprint of the certificate it was signed with, whose level was judged
    # at this check-in (SB-0558, SB-5623)


@dataclass
class ClientState:
    """What a data client keeps between messages."""

    own_id: str
    key: ec.EllipticCurvePrivateKey
    x5c: tuple[bytes, ...]
    trust: Trust
    manifest: tuple[Mapping[str, object], ...]  # its version manifest, newest first (SB-1320)
    supported_versions: tuple[Mapping[str, object], ...]
    replay: dict[str, int]  # jti -> when recorded (SB-0151)
    last_check_in: dict[str, int]  # OIS -> when its last check-in passed the signature check (SB-0560)
    check_ins: dict[str, list[HeldCheckIn]]  # OIS -> the check-ins held from it, the latest last
    over_limit: Callable[[str], int]  # the per-address rate (SB-0552), outside the protocol: the seconds until the
    # address is under it again, 0 when it is under it
    resolves_badly: Callable[[str], bool]  # SB-5502: whether an endpoint resolves to an address SB-0546 forbids
    new_id: Callable[[], str]  # a new lowercase UUID for each message the client signs (SB-0139)
    last_fault_report: dict[str, int] = field(default_factory=dict)  # OIS -> when the last fault report was
    # accepted from it (SB-0935)
    positions: dict[str, dict[str, payloads.Position]] = field(default_factory=dict)  # OIS -> flight -> the latest
    # position the client holds from it, from the area answers it verified (SB-0743, SB-0810)
    level_reported: dict[str, set[str]] = field(default_factory=dict)  # OIS -> the thumbprints of the certificates
    # it has judged below a list's level and reported, none twice (SB-5623)


@dataclass(frozen=True)
class CheckInHandled:
    """A check-in handled: the response, and what the client records, raises and owes.

    Before the signature validates, `row` holds only what SB-0922 counts, the address and the code, with the step
    that refused; after it, the row of SB-1207: the OIS, the check-in by hash, the lists that allow it (SB-0405)
    and the authorities whose data is marked (SB-0402).
    """

    response: HttpResponse  # the receipt, a signed error or an unsigned one
    row: Mapping[str, object]
    alerts: tuple[Mapping[str, object], ...]  # SB-0563, SB-0580, SB-5504
    fault_reports: tuple[OwedReport, ...]  # SB-0580: sent as soon as the limit of SB-0933 allows (SB-0940)
