"""The identification query on the OIS's side, the whole of section 7: the area query's gates, with gate 6's own
limits, then the test of each ID in place of the area applied, and the signed answer."""

from __future__ import annotations

from collections.abc import Sequence

from .. import authz, jose
from ..relied import Consulted
from ..trust import Trust
from . import answer, gates, handling, identify, rows
from .area import ChainArea
from .errors import JOSE
from .state import Handled, HttpRequest, HttpResponse, OisState

ID_ANSWER_TYP = "sb-id-response+jwt"
IDENTIFIED, NOT_AVAILABLE = "identified", "not-available"


def _result(found: identify.Result) -> dict[str, object]:
    """SB-0724, SB-0732: one result: the ID as it was asked and its status; when identified, how a flight was
    found, the root credentials that cover it and its Identification payload."""
    entry: dict[str, object] = {"flight_id": found.flight} if found.flight is not None else {"zone_id": found.area}
    if found.identification is None:
        return entry | {"status": NOT_AVAILABLE}
    entry["status"] = IDENTIFIED
    if found.by is not None:
        entry["by"] = found.by
    return entry | {"credentials": list(found.credentials), "identification": found.identification.payload}


def _warnings(evaluation: authz.Evaluation, chains: Sequence[ChainArea]) -> list[dict[str, object]]:
    """SB-0717: each authorization that does not count and each region a kept chain loses; none about an ID."""
    return answer.once(answer.rejected_warnings(evaluation) + answer.chain_warnings(chains))


def _answer(
    state: OisState,
    query: gates.IdQuery,
    evaluation: authz.Evaluation,
    chains: Sequence[ChainArea],
    found: Sequence[identify.Result],
    relied_on: dict[str, list[dict[str, object]]],
    now: int,
) -> HttpResponse:
    """SB-0730, SB-0731: 200 and the signed answer, bound to the query, even when it identifies nothing."""
    claims = answer.envelope(state, query, now) | {
        "relied_on": relied_on,
        "accepted": answer.accepted(chains),
        "warnings": _warnings(evaluation, chains),
        "results": [_result(one) for one in found],
    }
    body = jose.sign(claims, ID_ANSWER_TYP, state.key, state.x5c)
    return HttpResponse(200, {}, JOSE, body.encode("ascii"))


def _accept(state: OisState, trust: Trust, query: gates.IdQuery, seen: Consulted, now: int) -> Handled:
    """Gates 6 and 7, the chains kept, the test of each ID, then the signed answer and its row (SB-0734)."""
    gates.cost_of_ids(state, query, now)
    evaluation = handling.chains(state, trust, query, seen, now)
    chains = identify.kept(trust, evaluation.chains)
    found = identify.results(query, state.fleet, state.receipts.get(query.issuer, ()), chains, now)
    response = _answer(state, query, evaluation, chains, found, seen.relied_on(), now)
    entity: str = chains[0].chain.credential.claims["sub"]  # type: ignore[index, assignment]
    logged = rows.row(
        query,
        response,
        now,
        warnings=_warnings(evaluation, chains),
        entity=entity,
        area_applied=rows.by_chains(chains),
        flights=[one.operator for one in found if one.flight is not None and one.operator is not None],
    )
    return Handled(response, logged | {"chains": answer.chains_stated(chains)})


def id_query(state: OisState, request: HttpRequest, now: int) -> Handled:
    """SB-0710 to SB-0734: answer an identification query, or refuse it as section 9 writes it; `state` is updated."""
    return handling.handle(state, request, now, gates.read_id, _accept)  # type: ignore[arg-type]
