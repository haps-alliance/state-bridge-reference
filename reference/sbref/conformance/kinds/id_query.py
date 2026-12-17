"""The vectors of kind id-query: an HTTP request reaches an OIS, and the outcome is read from what it sends.

The flights of the fleet file carry their own identification where the OIS holds one."""

from __future__ import annotations

import json
from pathlib import Path

from ... import jose, payloads
from ...http import JOSE, HttpRequest
from ...ois import Handled, id_query
from ...state import Holdings
from ..runner import HANDLERS, Ran
from .area_query import _refusal, _state, jti_recorded


def _result(entry: dict) -> dict:
    """One result as the vectors name it: the ID asked, its status, and for an ID identified its root
    credentials, how a flight was found, and whether its Identification gives the aircraft."""
    found = {"id": entry["flight_id"] if "flight_id" in entry else entry["zone_id"], "status": entry["status"]}
    for key in ("credentials", "by"):
        if key in entry:
            found[key] = entry[key]
    if "identification" in entry:
        found["aircraft"] = payloads.identification(entry["identification"]).has_aircraft
    return found


def _answer(handled: Handled, claims: dict) -> dict:
    """The record of an accepted query: the claims of the signed answer and, for the chains kept, which no claim
    of an identification answer states, the OIS's row."""
    return {
        "outcome": "accepted",
        "status": handled.response.status,
        "chains": handled.row["chains"],
        "accepted": claims["accepted"],
        "warnings": claims["warnings"],
        "results": [_result(entry) for entry in claims["results"]],
        "relied_on": claims["relied_on"],
    }


def run_id_query(vector: dict, holdings: Holdings, root: Path) -> Ran:
    """An identification query arrives at the OIS of the context."""
    given = vector["input"]
    request = HttpRequest(
        given["method"], given["path"], given["content_type"], given["remote_address"], given["body"].encode("utf-8")
    )
    state = _state(vector, holdings, root)
    handled = id_query(state, request, holdings.now)
    response = handled.response
    recorded = {"jti_recorded": jti_recorded(state.replay, request.body)}
    if response.content_type != JOSE:
        return Ran(_refusal(handled, json.loads(response.body.decode("utf-8")), None) | recorded, (response.body,))
    message = response.body.decode("ascii")
    claims = jose.parse(message).claims
    if response.status == 200:
        return Ran(_answer(handled, claims) | recorded, (message,))
    return Ran(_refusal(handled, claims["problem"], claims) | recorded, (message,))


HANDLERS[("ois", "id-query")] = run_id_query
