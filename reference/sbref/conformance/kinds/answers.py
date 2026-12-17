"""The vectors of kind area-answer and id-answer: what came back for a query reaches the data client that sent it."""

from __future__ import annotations

from pathlib import Path

from ... import jose, payloads
from ...client import AnswerChecked, HeldCheckIn, check_area_answer, check_id_answer
from ...client.state import ClientState
from ...http import HttpResponse
from ...state import Holdings
from ..runner import HANDLERS, Ran
from .check_in import _client_state


def _state(vector: dict, holdings: Holdings, root: Path) -> ClientState:
    """What the data client holds and keeps, as the context gives it: the check-in it recorded from the OIS that
    answers, whose operators are those of its latest receipt, and the positions it holds from it."""
    state = _client_state(vector, holdings, root)
    recorded: dict = holdings.extra["check_in"]  # type: ignore[assignment]
    held = HeldCheckIn(tuple(recorded["endpoints"]), tuple(recorded["operators"]))
    state.check_ins.setdefault(recorded["ois"], []).append(held)
    given: list = holdings.extra.get("held_positions", [])  # type: ignore[assignment]
    positions = [payloads.position(value) for value in given]
    state.positions[recorded["ois"]] = {position.flight: position for position in positions}
    return state


def _outcome(checked: AnswerChecked) -> dict:
    """The outcome record, read from what the client's check gives back and from the fault report it signed."""
    if checked.error is not None:
        return {"outcome": checked.outcome, "code": checked.error["code"], "class": checked.error["class"]}
    outcome: dict = {"outcome": checked.outcome}
    if checked.fault_report is not None:
        owed = jose.parse(checked.fault_report.report).claims
        outcome["fault_report"] = owed["code"]
        if owed["code"] == "level-not-met":  # the authorities the report's `detail` names
            outcome["level_not_met"] = [name.strip() for name in owed["detail"].split(":", 1)[1].split(",")]
    if checked.outcome != "accepted":
        return outcome
    kept = checked.kept
    return outcome | {
        "anomalies": [dict(anomaly) for anomaly in checked.anomalies],
        "stale_view": [dict(entry) for entry in checked.stale_view],
        "answered": checked.answered,
        "dropped": [dict(entry) for entry in kept.dropped],
        # The vectors name a rejected authorization by its `jti` and its sub-reason only.
        "authorizations_rejected": [{"jti": entry.get("jti"), "reason": entry["reason"]} for entry in kept.rejected],
    }


def _run(check, vector: dict, holdings: Holdings, root: Path) -> Ran:  # noqa: ANN001 - one of the two checks
    """The response arrives at the data client of the context, for the request it sent."""
    given = vector["input"]
    answer = given["response"]
    response = HttpResponse(answer["status"], {}, answer["content_type"], answer["body"].encode("utf-8"))
    state = _state(vector, holdings, root)
    checked = check(state, given["request"], response, given["answered_from"], holdings.now)
    sent = () if checked.fault_report is None else (checked.fault_report.report,)
    return Ran(_outcome(checked), sent)


def run_area_answer(vector: dict, holdings: Holdings, root: Path) -> Ran:
    """What came back for an area query."""
    return _run(check_area_answer, vector, holdings, root)


def run_id_answer(vector: dict, holdings: Holdings, root: Path) -> Ran:
    """What came back for an identification query."""
    return _run(check_id_answer, vector, holdings, root)


HANDLERS[("client", "area-answer")] = run_area_answer
HANDLERS[("client", "id-answer")] = run_id_answer
