"""The network address a request is counted against, behind a reverse proxy (SB-0552, SB-0626).

Pure: standard library `ipaddress` only. No clock, no socket, no file.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def networks(values: Iterable[str]) -> tuple[Network, ...]:
    """Each value is one address or one network, read strictly; a value that is neither raises `ValueError`."""
    found: list[Network] = []
    for value in values:
        if not isinstance(value, str):  # a number would be read as an address
            raise ValueError(f"{value!r} is neither an address nor a network")
        try:
            found.append(ipaddress.ip_network(value, strict=True))
        except ValueError as exc:
            raise ValueError(f"{value!r} is neither an address nor a network ({exc})") from exc
    return tuple(found)


def _inside(address: ipaddress.IPv4Address | ipaddress.IPv6Address, trusted: Sequence[Network]) -> bool:
    return any(address in network for network in trusted)


# READING R8-1: behind a proxy it is told to trust, the runtime counts the right-most address of X-Forwarded-For
# that is not itself such a proxy; from any other connection the header is ignored.
def caller_address(peer: str, forwarded_for: Sequence[str], trusted: Sequence[Network]) -> str:
    """The network address a request is counted against (SB-0552, SB-0626)."""
    try:
        peer_address = ipaddress.ip_address(peer)
    except ValueError:
        return peer
    if not _inside(peer_address, trusted):
        return peer
    entries = [entry.strip() for entry in ",".join(forwarded_for).split(",")]
    for entry in reversed(entries):
        try:
            address = ipaddress.ip_address(entry)
        except ValueError:
            return peer
        if _inside(address, trusted):
            continue
        return str(address)
    return peer
