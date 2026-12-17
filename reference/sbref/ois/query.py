"""The area query on the OIS's side, the whole of section 6: the gates, the area applied, the selection, the answer."""

from __future__ import annotations

from ..relied import Consulted
from ..trust import Trust
from . import answer, area, gates, handling, rows, selection
from .state import Handled, HttpRequest, OisState


def _accept(state: OisState, trust: Trust, query: gates.Query, seen: Consulted, now: int) -> Handled:
    """Gates 6 and 7, the area applied and the selection, then the signed answer and its row."""
    gates.cost(state, query, now)
    evaluation = handling.chains(state, trust, query, seen, now)
    applied = area.apply(trust, query, evaluation.chains)
    recorded = state.receipts.get(query.issuer, ())
    selected = selection.select(query, state.fleet, recorded, applied, now)
    response = answer.answer(state, query, evaluation, applied, selected, seen.relied_on(), now)
    entity: str = applied.chains[0].chain.credential.claims["sub"]  # type: ignore[index, assignment]
    logged = rows.row(
        query,
        response,
        now,
        warnings=answer.warnings(evaluation, applied, selected),
        entity=entity,
        area_applied=rows.by_reference(applied, query),
        flights=[position.operator for position, _tags in selected.flights],
    )
    return Handled(response, logged)


def area_query(state: OisState, request: HttpRequest, now: int) -> Handled:
    """SB-0620 to SB-0687: answer an area query, or refuse it as section 9 writes it; `state` is updated."""
    return handling.handle(state, request, now, gates.read, _accept)  # type: ignore[arg-type]
