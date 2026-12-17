"""What a receiver holds, as plain data."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric import ec


@dataclass(frozen=True)
class Profile:
    """The values of the certificate profile that every receiver shares."""

    message_signing_eku: str
    levels: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class StateUnit:
    """What a participant configures for one state (section 2; decisions 0035, 0036)."""

    code: str
    authorities: tuple[str, ...]
    statements: tuple[str, ...]
    anchors: tuple[bytes, ...]
    cas: tuple[str, ...]


@dataclass(frozen=True)
class HeldFile:
    """A signed file as held, with the time it was fetched when that is known."""

    raw: str
    fetched_at: int | None = None


@dataclass(frozen=True)
class Holdings:
    """Everything a receiver holds when it judges one input."""

    now: int
    profile: Profile
    trust_anchors: tuple[bytes, ...]
    states: tuple[StateUnit, ...]
    lists: tuple[HeldFile, ...]
    crls: tuple[bytes, ...]
    boundary_maps: Mapping[str, bytes]
    supported_versions: tuple[Mapping[str, object], ...]
    extra: Mapping[str, object]


class Signer(Protocol):
    """Whoever signs a message it sends: an OIS or a data client, with its ID, its key and its chain (section 1)."""

    own_id: str
    key: ec.EllipticCurvePrivateKey
    x5c: tuple[bytes, ...]
    new_id: Callable[[], str]  # a new lowercase UUID for each message it signs (SB-0139)
