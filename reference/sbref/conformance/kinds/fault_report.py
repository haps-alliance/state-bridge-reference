"""The vectors of kind fault-report: a fault report reaches an OIS or a data client (section 9)."""

from __future__ import annotations

import json
from pathlib import Path

from ... import jose
from ...faults import fault_report
from ...http import JOSE, HttpRequest
from ...ois import Handled
from ...state import Holdings
from ..runner import HANDLERS, Ran
from .area_query import _refusal, _state, jti_recorded
from .check_in import _client_state


def _accepted(handled: Handled, claims: dict) -> dict:
    """The record of an accepted report: the status, and the receipt sent by who signs it, for whom, and the
    report it is bound to."""
    receipt = {key: claims[key] for key in ("iss", "aud", "request")}
    return {"outcome": "accepted", "status": handled.response.status, "receipt": receipt}


def _run(state, vector: dict, holdings: Holdings) -> Ran:  # noqa: ANN001 - an OIS's or a data client's state
    """The report arrives; the outcome is read from the response as it went on the wire, and the gate from the row."""
    given = vector["input"]
    request = HttpRequest(
        given["method"], given["path"], given["content_type"], given["remote_address"], given["body"].encode("utf-8")
    )
    handled = fault_report(state, request, holdings.now)
    response = handled.response
    recorded = {"jti_recorded": jti_recorded(state.replay, request.body)}
    if response.content_type != JOSE:
        return Ran(_refusal(handled, json.loads(response.body.decode("utf-8")), None) | recorded, (response.body,))
    message = response.body.decode("ascii")
    return Ran(_accepted(handled, jose.parse(message).claims) | recorded, (message,))


def run_ois_fault_report(vector: dict, holdings: Holdings, root: Path) -> Ran:
    """A fault report arrives at the OIS of the context."""
    return _run(_state(vector, holdings, root), vector, holdings)


def run_client_fault_report(vector: dict, holdings: Holdings, root: Path) -> Ran:
    """A fault report arrives at the data client of the context."""
    return _run(_client_state(vector, holdings, root), vector, holdings)


HANDLERS[("ois", "fault-report")] = run_ois_fault_report
HANDLERS[("client", "fault-report")] = run_client_fault_report
