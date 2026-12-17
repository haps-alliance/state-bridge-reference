"""The verifier: recompute the outcome of a test vector from its input and context, and compare."""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from .. import codes
from . import checkin, faults, held as _held, identification, lists
from .client import compute_client
from .compare import compare
from .held import Held
from .ois import compute_ois

__all__ = ["compute", "compare", "DISPATCH"]

DISPATCH: dict[tuple[str, str], Callable[[dict, Held], dict]] = {
    ("ois", "area-query"): compute_ois,
    ("client", "area-answer"): compute_client,
    ("ois", "id-query"): identification.compute_ois_id,
    ("client", "id-answer"): identification.compute_client_id,
    ("client", "check-in"): checkin.compute_client_check_in,
    ("ois", "receipt"): checkin.compute_ois_receipt,
    ("ois", "check-in-plan"): checkin.compute_ois_plan,
    ("ois", "list"): lists.compute_list,
    ("client", "list"): lists.compute_list,
    ("ois", "boundary-map"): lists.compute_boundary_map,
    ("client", "boundary-map"): lists.compute_boundary_map,
    ("ois", "fault-report"): faults.compute_fault_report,
    ("client", "fault-report"): faults.compute_fault_report,
}


HTTP_KINDS = ("area-query", "id-query", "check-in", "fault-report")


def jti_recorded(vector: dict, held: Held, outcome: dict) -> bool:
    """Whether the receiver holds the message's `jti` against replay afterwards (README; SB-0151, SB-0648, SB-0713): a query once
    it passes the rate and cost limits of gate 6 (so one refused for rate or cost, or at an earlier gate, is not recorded, one
    refused later is), a check-in once it passes the per-OIS limit (step 5), a check-out once its signature validates, and a fault
    report it accepts. A `jti` the receiver already held stays held."""
    from . import envelope
    from .. import jws
    try:
        jti = jws.parse(vector["input"]["body"]).claims.get("jti")
    except (jws.JwsError, KeyError):
        jti = None
    if isinstance(jti, str) and envelope.replayed(jti, held.context.get("replay", []), held.time):
        return True
    if outcome.get("outcome") == "accepted":
        return True
    kind, gate = vector["kind"], outcome.get("gate")
    if kind in ("area-query", "id-query"):
        return gate == 7 or (gate == 6 and outcome.get("code") not in ("rate-limited", "too-complex"))
    if kind == "check-in":
        return outcome.get("step") in (6, 7)
    return False


def compute(vector: dict, root: Path) -> dict:
    """The outcome of a vector, shaped like its expected outcome. root is the repository root."""
    key = (vector.get("role"), vector.get("kind"))
    if key not in DISPATCH:
        raise ValueError(f"no verifier for role {key[0]!r} and kind {key[1]!r}")
    held = _held.load(vector, Path(root))
    outcome = DISPATCH[key](vector, held)
    if vector["kind"] in HTTP_KINDS and isinstance(outcome, dict):
        outcome.setdefault("jti_recorded", jti_recorded(vector, held, outcome))
    # The verifier is a receiver that sends only the codes of V0 (SB-0915): a code it computes that section 9 does not list for
    # V0 is a defect of the verifier or of the vector, never an outcome.
    problems = codes.outcome_violations(outcome)
    if problems:
        raise ValueError("; ".join(problems))
    return outcome
