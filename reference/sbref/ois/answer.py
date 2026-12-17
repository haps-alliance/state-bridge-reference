"""The answer (SB-0680 to SB-0686): the signed claims, the warnings, and what the decision relied on."""

from __future__ import annotations

from collections.abc import Sequence

from .. import authz, jose, params
from ..relied import Consulted
from .area import DROPPED, Applied, ChainArea
from .errors import JOSE
from .gates import Message, Query
from .selection import Selected
from .state import HttpResponse, OisState

ANSWER_TYP = "sb-area-response+jwt"

__all__ = [
    "ANSWER_TYP",
    "Consulted",
    "accepted",
    "answer",
    "chain_warnings",
    "chains_stated",
    "envelope",
    "once",
    "rejected",
    "rejected_warnings",
    "warnings",
]


def rejected(link: authz.Link) -> dict[str, object]:
    """SB-0653, SB-0342: one authorization that does not count: its position, its `jti` when read, and why."""
    entry: dict[str, object] = {"index": link.index}
    if link.jti is not None:
        entry["jti"] = link.jti
    entry["reason"] = link.reason
    entry.update(link.detail)
    return entry


def _item_warnings(applied: Applied) -> list[dict[str, object]]:
    """SB-0660: one warning for each request item dropped."""
    found: list[dict[str, object]] = []
    for item, status, reason in applied.statuses:
        if status == DROPPED:
            named = {} if item.region is None else {"region": item.region}
            found.append({"code": "region-dropped", "reason": reason, "index": item.index, **named})
    return found


def chain_warnings(chains: Sequence[ChainArea]) -> list[dict[str, object]]:
    """SB-0657, SB-0669, SB-0717: one warning for each region a chain answered for loses: to the cut, naming its
    root credential, or because its delegation names it beyond its credential, naming the delegation."""
    lost: list[dict[str, object]] = []
    for chain in chains:
        for region in chain.capped:
            lost.append({"code": "region-dropped", "reason": "capped", "region": region, "jti": chain.root})
        delegation = chain.chain.delegation
        for region in chain.beyond if delegation is not None else ():
            warning = {"code": "region-dropped", "reason": "outside-authorization", "region": region}
            lost.append({**warning, "jti": delegation.jti})
    return once(lost)


def rejected_warnings(evaluation: authz.Evaluation) -> list[dict[str, object]]:
    """SB-0652: a warning for each authorization that is invalid or in no valid chain, with its sub-reason."""
    return [{"code": "credential-rejected", **rejected(link)} for link in evaluation.links if link.reason is not None]


def warnings(evaluation: authz.Evaluation, applied: Applied, selected: Selected) -> list[dict[str, object]]:
    """SB-0652, SB-0685, SB-0912: everything dropped, each with its sub-reason or its count."""
    found = rejected_warnings(evaluation) + _item_warnings(applied) + chain_warnings(applied.chains)
    if selected.left_out:
        found.append({"code": "truncated", "count": selected.left_out})
    return once(found)


def once(found: Sequence[dict[str, object]]) -> list[dict[str, object]]:
    """SB-0685, SB-0717: a warning is given once: two that agree in every member are one."""
    return [warning for index, warning in enumerate(found) if warning not in found[:index]]


def chains_stated(chains: Sequence[ChainArea]) -> list[dict[str, object]]:
    """SB-0666: each chain answered for: its authorizations, the regions every link grants by name after the cut,
    those the cut removed, and the boundary-map version it was evaluated in."""
    return [
        {
            "authorizations": [link.jti for link in chain.chain.links],
            "regions": list(chain.regions),
            "capped": list(chain.capped),
            "boundary_map": chain.version,
        }
        for chain in chains
    ]


def _area_applied(applied: Applied) -> dict[str, object]:
    """SB-0666: each request item with its status, and each chain answered for."""
    items = []
    for item, status, reason in applied.statuses:
        items.append({"index": item.index, "status": status} | ({} if reason is None else {"reason": reason}))
    return {"items": items, "chains": chains_stated(applied.chains)}


def accepted(chains: Sequence[ChainArea]) -> list[dict[str, object]]:
    """SB-0683, SB-0731: every authorization of the chains answered for, by `jti` with its expiry."""
    found: dict[str, dict[str, object]] = {}
    for chain in chains:
        for link, grant in zip(chain.chain.links, chain.chain.grants):
            found.setdefault(link.jti, {"jti": link.jti, "exp": grant.exp})  # type: ignore[arg-type]
    return list(found.values())


def envelope(state: OisState, query: Message, now: int) -> dict[str, object]:
    """SB-0681, SB-0139: the claims every answer starts with, bound to the request it answers."""
    return {
        "iss": state.own_id,
        "aud": query.issuer,
        "iat": now,
        "jti": state.new_id(),
        "sb_ver": {"core": params.SPEC_CORE},
        "request": query.binding,
    }


def _operators(state: OisState, client: str) -> list[dict[str, object]]:
    """SB-5600: each operator of the client's latest receipt, complete or not, and since when. An operator of that
    receipt that the fleet does not hold, one the OIS no longer answers for, is not complete, `since` the `iat` of
    that receipt, the last time both sides know the OIS answered for it; with no `iat` known there is no `since` to
    give, and the operator is left out."""
    recorded = state.receipts.get(client, ())
    found: list[dict[str, object]] = []
    held = set()
    for picture in state.fleet.operators:
        if picture.id in recorded:
            held.add(picture.id)
            since = {} if picture.complete else {"since": picture.since}
            found.append({"id": picture.id, "complete": picture.complete, **since})
    issued = state.receipt_times.get(client)
    for operator in recorded:
        if operator not in held and issued is not None:
            found.append({"id": operator, "complete": False, "since": issued})
    return found


def answer(
    state: OisState,
    query: Query,
    evaluation: authz.Evaluation,
    applied: Applied,
    selected: Selected,
    relied_on: dict[str, list[dict[str, object]]],
    now: int,
) -> HttpResponse:
    """SB-0680, SB-0681, SB-5608, SB-0684: the signed answer, bound to the request."""
    claims = envelope(state, query, now)
    if query.boundary_map is not None:
        claims["boundary_map"] = query.boundary_map
    claims |= {
        "relied_on": relied_on,
        "area_applied": _area_applied(applied),
        "accepted": accepted(applied.chains),
        "warnings": warnings(evaluation, applied, selected),
        "operators": _operators(state, query.issuer),
        "truncated": selected.left_out > 0,
        "next_poll_s": params.POLL_FLOOR_S,
    }
    if query.positions:
        claims["flights"] = [{"credentials": list(tags), "position": at.payload} for at, tags in selected.flights]
    if query.cooperative_zones:
        claims["cooperative_zones"] = [
            {"extends_beyond": beyond, "zone": area.payload} for area, beyond in selected.areas
        ]
    body = jose.sign(claims, ANSWER_TYP, state.key, state.x5c)
    return HttpResponse(200, {}, JOSE, body.encode("ascii"))
