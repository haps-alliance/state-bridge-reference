"""What an OIS is given and what it keeps from one request to the next (section 6)."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric import ec

from .. import authz, params, payloads
from ..http import HttpRequest, HttpResponse
from ..trust import Trust

__all__ = ["Fleet", "Handled", "HttpRequest", "HttpResponse", "OisState", "OperatorPicture", "record_first_verified"]


@dataclass(frozen=True)
class OperatorPicture:
    """SB-5600, SB-1110: whether the OIS's picture of an operator is complete and, if not, since when."""

    id: str
    complete: bool
    since: int | None = None


@dataclass(frozen=True)
class Fleet:
    """The latest fleet state: the operators the OIS answers for, their flights and their cooperative zones."""

    operators: tuple[OperatorPicture, ...]
    positions: tuple[payloads.Position, ...]  # the latest position of each flight still airborne (SB-0617)
    areas: tuple[payloads.CooperativeZone, ...]
    identifications: Mapping[str, payloads.Identification] = field(default_factory=dict)  # flight -> what is fixed
    # for it: its operator, the operator's contact and its aircraft (section 7); a flight with none has none here


@dataclass
class OisState:
    """What an OIS keeps from one request to the next."""

    own_id: str
    key: ec.EllipticCurvePrivateKey
    x5c: tuple[bytes, ...]
    trust: Trust
    fleet: Fleet
    receipts: dict[str, tuple[str, ...]]  # client -> the operators of its latest receipt (SB-0671)
    replay: dict[str, int]  # jti -> when recorded (SB-0151, SB-0648)
    last_accepted: dict[str, int]  # client -> when its last area query passed gate 5 (SB-0645)
    over_limit: Callable[[str], int]  # the per-address rate (SB-0626), outside the protocol: the seconds until the
    # address is under it again, 0 when it is under it
    first_verified: dict[str, int]  # SHA-256 of an authorization -> when it was first verified (SB-1022)
    supported_versions: tuple[Mapping[str, object], ...]
    new_id: Callable[[], str]  # a new lowercase UUID for each message the OIS signs (SB-0139)
    manifests: dict[str, tuple[Mapping[str, object], ...]] = field(default_factory=dict)  # client -> the manifest of
    # its latest receipt, which replaces the copies of the lists that name it (SB-0568)
    receipt_times: dict[str, int] = field(default_factory=dict)  # client -> the `iat` of its latest receipt, the
    # last time both sides know the OIS answered for the operators it names (SB-5600)
    last_id_query: dict[str, int] = field(default_factory=dict)  # client -> when its last identification query
    # passed gate 5 (SB-0711)
    last_fault_report: dict[str, int] = field(default_factory=dict)  # sender -> when the last fault report was
    # accepted from it (SB-0935)
    first_verified_until: dict[str, int] = field(default_factory=dict)  # SHA-256 of an authorization -> its expiry,
    # for the entries the OIS wrote itself (SB-1025)


@dataclass(frozen=True)
class Handled:
    """A request handled: the response, and what the receiver records of it.

    For a request that passed gate 5, `row` is the light row of SB-1201; before that it holds only what SB-0922
    counts, the address and the code. A refusal at a gate adds `gate`, the gate that refused it. A fault report
    is handled the same way, by an OIS or by a data client, and `alerts` holds the alert its acceptance raises
    (SB-0936).
    """

    response: HttpResponse
    row: Mapping[str, object]
    alerts: tuple[Mapping[str, object], ...] = ()
    verified: tuple[authz.Verified, ...] = ()  # SB-1025: the authorizations verified with success while it was handled


def record_first_verified(state: OisState, verified: Iterable[authz.Verified], now: int) -> None:
    """SB-1025, SB-1022, SB-0654: write the time of the first success for each authorization verified, never moving
    an entry already there, and let go the entries of authorizations that have expired; the record is not the result
    cache and nothing that arrives, a list or a CRL, clears it."""
    for found in verified:
        if found.digest not in state.first_verified:
            state.first_verified[found.digest] = now
            state.first_verified_until[found.digest] = found.exp
    for digest, exp in list(state.first_verified_until.items()):
        if now > exp + params.CLOCK_WINDOW_S:  # SB-0346: an authorization past its expiry is refused anyway
            del state.first_verified_until[digest]
            state.first_verified.pop(digest, None)
