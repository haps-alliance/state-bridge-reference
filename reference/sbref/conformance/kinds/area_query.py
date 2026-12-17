"""The vectors of kind area-query: an HTTP request reaches an OIS, and the outcome is read from what it sends."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Callable
from pathlib import Path

from ... import codes, jose, params, payloads, responses
from ...ois import Fleet, Handled, HttpRequest, OisState, OperatorPicture, area_query
from ...state import Holdings
from ...trust import Trust
from ..context import own_key
from ..runner import HANDLERS, Ran

_PROBLEM_PREFIX = "urn:sb:problem:"
_JOSE = "application/jose"


def _fleet(vector: dict, root: Path) -> Fleet:
    """The context's fleet file: the operators the OIS answers for, their flights and their cooperative zones; a
    context that names none, a fault report's, gives an OIS with no traffic.

    A flight gives its `flight_id`, its latest `position` when the OIS holds one and its `identification` when it
    holds one; the harness makes no Identification of its own. The flight's `operator_id` is a payload field's name
    (decision 0068): the operator is read from the position or from the cooperative zone that names the flight.
    """
    if "fleet" not in vector["context"]:
        return Fleet((), (), ())
    path = root / vector["context"]["fleet"]
    if not path.is_file():
        raise FileNotFoundError(f"{vector.get('id', '?')}: {vector['context']['fleet']} does not exist")
    held = json.loads(path.read_text(encoding="utf-8"))
    flights = held["flights"]
    return Fleet(
        operators=tuple(OperatorPicture(o["id"], o["complete"], o.get("since")) for o in held["operators"]),
        positions=tuple(payloads.position(flight["position"]) for flight in flights if "position" in flight),
        areas=tuple(payloads.cooperative_zone(entry["zone"]) for entry in held["cooperative_zones"]),
        identifications={
            flight["flight_id"]: payloads.identification(flight["identification"])
            for flight in flights
            if "identification" in flight
        },
    )


def _id_source(seed: str) -> Callable[[], str]:
    """A source of lowercase UUIDs for the messages the participant signs, the same at every run of one vector."""
    count = 0

    def new_id() -> str:
        nonlocal count
        count += 1
        digest = hashlib.sha256(f"{seed}:{count}".encode()).digest()
        return str(uuid.UUID(bytes=digest[:16], version=4))

    return new_id


def _state(vector: dict, holdings: Holdings, root: Path) -> OisState:
    """What the OIS holds and keeps, as the context gives it."""
    extra = holdings.extra
    own_id = extra["ois"]
    key, x5c = own_key(own_id, root)  # type: ignore[arg-type]
    limited = extra.get("remote_address") if extra.get("address_over_limit") else None
    verified = extra.get("verified_authorizations", [])
    return OisState(
        own_id=own_id,  # type: ignore[arg-type]
        key=key,
        x5c=x5c,
        trust=Trust(holdings),
        fleet=_fleet(vector, root),
        receipts={client: tuple(named) for client, named in extra.get("receipts", {}).items()},  # type: ignore[union-attr]
        replay={entry["jti"]: entry["at"] for entry in extra.get("replay", [])},  # type: ignore[union-attr]
        last_accepted=dict(extra.get("last_accepted", {})),  # type: ignore[call-overload]
        over_limit=lambda address: params.POLL_FLOOR_S if address == limited else 0,  # no vector gives the wait
        first_verified={
            jose.sha256_b64url(entry["authorization"].encode("utf-8")): entry["first_verified"]
            for entry in verified  # type: ignore[union-attr]
        },
        supported_versions=holdings.supported_versions,
        new_id=_id_source(str(vector.get("id"))),
        receipt_times=dict(extra.get("receipt_times", {})),  # type: ignore[call-overload]
        last_id_query=dict(extra.get("last_id_query", {})),  # type: ignore[call-overload]
        last_fault_report=dict(extra.get("last_fault_report", {})),  # type: ignore[call-overload]
    )


def _refusal(handled: Handled, problem: dict, claims: dict | None) -> dict:
    """The record of a refusal, read from the problem the OIS sent and from the gate in its row."""
    response = handled.response
    if problem.get("status") != response.status:
        raise ValueError(f"the problem says {problem.get('status')}, the HTTP status is {response.status}")
    code = str(problem.get("type", ""))[len(_PROBLEM_PREFIX):]
    outcome = {
        "outcome": "refused",
        "status": response.status,
        "code": code,
        "class": codes.ERROR_CODES[code][1],
        "signed": claims is not None,
        "retry_after": "Retry-After" in response.headers,
    }
    if "Retry-After" in response.headers:
        outcome["retry_after_s"] = int(response.headers["Retry-After"])
    if handled.row.get("gate") is not None:
        outcome["gate"] = handled.row["gate"]
    for key in ("versions", "time", "rejected"):
        if key in problem:
            outcome[key] = problem[key]
    if claims is not None and "relied_on" in claims:
        outcome["relied_on"] = claims["relied_on"]
    return outcome


def _answer(claims: dict) -> dict:
    """The record of an accepted query, read from the claims of the signed answer."""
    applied = claims["area_applied"]
    returned = claims.get("flights", [])
    flights = [(payloads.position(flight["position"]).flight, flight["credentials"]) for flight in returned]
    areas = claims.get("cooperative_zones", [])
    return {
        "outcome": "accepted",
        "status": 200,
        "boundary_map": claims.get("boundary_map"),
        "items": applied["items"],
        "chains": applied["chains"],
        "accepted": claims["accepted"],
        "warnings": claims["warnings"],
        "operators": claims["operators"],
        "truncated": claims["truncated"],
        "flights": [flight for flight, _tags in flights],
        "flight_count": len(flights),
        "flight_credentials": dict(flights),
        "cooperative_zones": [
            {"zone": payloads.cooperative_zone(entry["zone"]).area, "extends_beyond": entry["extends_beyond"]}
            for entry in areas
        ],
        "relied_on": claims["relied_on"],
    }


def _outcome(handled: Handled) -> tuple[dict, str | bytes]:
    """The outcome record and the message sent, both from the response as it went on the wire."""
    response = handled.response
    if response.content_type != _JOSE:
        return _refusal(handled, json.loads(response.body.decode("utf-8")), None), response.body
    message = response.body.decode("ascii")
    claims = jose.parse(message).claims
    if response.status == 200:
        return _answer(claims), message
    return _refusal(handled, claims["problem"], claims), message


def jti_recorded(replay: dict[str, int], body: bytes) -> bool:
    """Whether the receiver holds the message's `jti` against replay: false for a message whose `jti` cannot be read."""
    jti = responses.readable_jti(body)
    return jti is not None and jti in replay


def _first_verified(state: OisState, body: bytes) -> dict[str, int]:
    """The OIS's record of SB-1025 after the request, by `jti`, for each authorization the request carried that the
    record holds."""
    try:
        carried = jose.parse(body.decode("ascii")).claims["authorizations"]
    except (UnicodeDecodeError, jose.Malformed, KeyError):
        return {}
    found: dict[str, int] = {}
    for raw in carried if isinstance(carried, list) else ():
        when = state.first_verified.get(jose.sha256_b64url(str(raw).encode("utf-8")))
        jti = responses.readable_jti(str(raw).encode("utf-8"))
        if when is not None and jti is not None:
            found[jti] = when
    return found


def run_area_query(vector: dict, holdings: Holdings, root: Path) -> Ran:
    """An area query arrives at the OIS of the context."""
    given = vector["input"]
    request = HttpRequest(
        given["method"], given["path"], given["content_type"], given["remote_address"], given["body"].encode("utf-8")
    )
    state = _state(vector, holdings, root)
    handled = area_query(state, request, holdings.now)
    outcome, message = _outcome(handled)
    outcome["jti_recorded"] = jti_recorded(state.replay, request.body)
    outcome["first_verified"] = _first_verified(state, request.body)
    return Ran(outcome, (message,))


HANDLERS[("ois", "area-query")] = run_area_query
