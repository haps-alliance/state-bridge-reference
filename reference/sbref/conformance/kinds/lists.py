"""The vectors of kind list and boundary-map: a new copy of a list, or a boundary-map file, arrives."""

from __future__ import annotations

from pathlib import Path

from ...state import HeldFile, Holdings
from ...trust import Copy, Trust
from ..runner import HANDLERS, Ran


def _held_copies(vector: dict, root: Path) -> list[HeldFile]:
    """The context's held_copies: each a list file with the time it was fetched."""
    found = []
    for item in vector["context"].get("held_copies", []):
        path = root / item["list"]
        if not path.is_file():
            raise FileNotFoundError(f"{vector.get('id', '?')}: {item['list']} does not exist")
        found.append(HeldFile(path.read_text(encoding="utf-8").rstrip(), item.get("fetched_at")))
    return found


def _named(copy: Copy | None) -> dict | None:
    """A copy as the vectors name it: by issuer, kind and sequence number."""
    return None if copy is None else {"issuer": copy.issuer, "list": copy.kind, "seq": copy.seq}


def run_list(vector: dict, holdings: Holdings, root: Path) -> Ran:
    """A new copy of a list is offered to what the receiver holds."""
    trust = Trust(holdings, _held_copies(vector, root))
    given, fetched_as = vector["input"], vector["input"]["as"]
    offered = trust.offer(
        given["fetched_from"], fetched_as["issuer"], fetched_as["list"], given["body"], fetched_as.get("listed_by")
    )
    outcome: dict = {"outcome": offered.outcome, "held": _named(offered.held)}
    if offered.reason is not None:
        outcome["reason"] = offered.reason
    if offered.alert is not None:
        outcome["alert"] = dict(offered.alert)
    return Ran(outcome)


def run_boundary_map(vector: dict, holdings: Holdings, root: Path) -> Ran:
    """A boundary-map file is offered to what the receiver holds."""
    trust = Trust(holdings, _held_copies(vector, root))
    given = vector["input"]
    body = given["body"]
    offered = trust.offer_map(given["fetched_from"], body.encode("utf-8") if isinstance(body, str) else body)
    held = None if offered.held is None else {"version": offered.held.version, "sha256": offered.held.sha256}
    outcome: dict = {"outcome": offered.outcome, "held": held}
    if offered.reason is not None:
        outcome["reason"] = offered.reason
    if offered.alert is not None:  # `not-a-boundary-map` (SB-0526) or `shape-invalid` with its regions (SB-5506)
        outcome["alert"] = dict(offered.alert)
    return Ran(outcome)


for _role in ("ois", "client"):
    HANDLERS[(_role, "list")] = run_list
    HANDLERS[(_role, "boundary-map")] = run_boundary_map
