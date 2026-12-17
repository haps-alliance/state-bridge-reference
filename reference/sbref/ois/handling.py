"""What an area query and an identification query share around their own last step (SB-0620, SB-0710, SB-0714):
gates 1 to 5, gate 7, and the refusal written as section 9 asks, with its row."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace

from .. import authz
from ..relied import Consulted
from ..trust import Trust
from . import answer, errors, gates, rows
from .errors import Refused
from .gates import IdQuery, Query
from .state import Handled, HttpRequest, OisState, record_first_verified

Read = Callable[[OisState, Trust, HttpRequest, int], "Query | IdQuery"]  # gate 2 of one kind of query
Accept = Callable[[OisState, Trust, "Query | IdQuery", Consulted, int], Handled]  # gate 6 on, for that kind


def _authenticate(
    state: OisState, trust: Trust, request: HttpRequest, seen: Consulted, now: int, read: Read
) -> Query | IdQuery:
    """Gates 1 to 5 (SB-0620, SB-0710): any refusal here is unsigned, since the OIS does not yet know who is asking."""
    gates.size_and_rate(state, request)
    query = read(state, trust, request, now)
    listings = gates.listed(trust, query)
    checks = gates.certificate(trust, query, listings)
    gates.signature(query)
    seen.listings(listings)
    seen.certificate(checks)
    return query


def chains(state: OisState, trust: Trust, query: Query | IdQuery, seen: Consulted, now: int) -> authz.Evaluation:
    """Gate 7 (SB-0650 to SB-0653, SB-0714): each authorization checked; with no valid chain, the signed refusal."""
    evaluation = authz.evaluate(
        query.authorizations, query.issuer, query.signed.x5c, trust, state.first_verified, now,
        query.boundary_map if isinstance(query, Query) else None,  # SB-0716: an identification query names none
    )  # fmt: skip
    seen.chains(evaluation.relied)
    seen.verifications(evaluation.verified)  # SB-1025
    if not evaluation.chains:
        listed = [answer.rejected(link) for link in evaluation.links]
        raise Refused(7, "credential-invalid", signed=True, rejected=listed)
    return evaluation


def handle(state: OisState, request: HttpRequest, now: int, read: Read, accept: Accept) -> Handled:
    """A query through its gates: answered by `accept`, or refused, unsigned up to gate 5 and signed after it,
    but a 429 (SB-0622, SB-0623); `state` is updated."""
    trust = state.trust.at(now)  # SB-5619: the copies held now are the ones the request is judged on
    seen = Consulted()
    try:
        query = _authenticate(state, trust, request, seen, now, read)
    except Refused as refusal:
        return Handled(errors.unsigned(refusal), rows.uncounted(refusal.gate, request.remote_address, refusal.code))
    try:
        handled = accept(state, trust, query, seen, now)
    except Refused as refusal:
        if refusal.signed:  # SB-0623: signed from gate 6 on, but a 429
            response = errors.signed(refusal, state, query.issuer, query.binding, seen.relied_on(), now)
        else:
            response = errors.unsigned(refusal)
        handled = Handled(response, rows.row(query, response, now, gate=refusal.gate, code=refusal.code))
    handled = replace(handled, verified=seen.verified())  # SB-1025: carried out with the response
    record_first_verified(state, handled.verified, now)
    return handled
