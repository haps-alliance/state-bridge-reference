"""The receipt, and what a data client records, raises and owes for a check-in it accepts (SB-0563 to SB-0581)."""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping

from .. import faults, jose, params, versions
from ..http import JOSE, HttpResponse
from .steps import CheckIn
from .state import ClientState, HeldCheckIn

RECEIPT_TYP = "sb-check-in-receipt+jwt"


def usable_version(state: ClientState, check_in: CheckIn, now: int) -> Mapping[str, object] | None:
    """Step 7 (SB-0561, SB-1325): the highest version the check-in lists that the manifest holds, not past its sunset
    (SB-0926: past at or before the clock)."""
    return versions.highest_usable(state.manifest, check_in.signed.claims["versions"], now)  # type: ignore[arg-type]


def receipt(state: ClientState, check_in: CheckIn, now: int) -> HttpResponse:
    """SB-0565, SB-0579: 200 and a signed receipt, bound to the check-in; a check-out's ends the lease now."""
    claims: dict[str, object] = {
        "iss": state.own_id,
        "aud": check_in.issuer,
        "iat": now,
        "jti": state.new_id(),
        "sb_ver": {"core": params.SPEC_CORE},
        "request": check_in.binding,
        "lease_until": now if check_in.check_out else check_in.lease_until,
    }
    if not check_in.check_out:
        claims["operators"] = [dict(operator) for operator in check_in.operators]
    claims["versions"] = [dict(entry) for entry in state.manifest]
    body = jose.sign(claims, RECEIPT_TYP, state.key, state.x5c)
    return HttpResponse(200, {}, JOSE, body.encode("ascii"))


def _in_lease(held: HeldCheckIn, now: int) -> bool:
    """SB-0585: a lease holds until it runs out on the client's clock, with the leeway of P-01."""
    return held.lease_until is not None and now <= held.lease_until + params.CLOCK_WINDOW_S


def claimed_twice(state: ClientState, check_in: CheckIn, now: int) -> list[dict[str, object]]:
    """SB-0563: an alert for each operator that another OIS's check-in, still within its lease, also names."""
    named = [operator["id"] for operator in check_in.operators]
    found = []
    for other, held in state.check_ins.items():
        latest = held[-1] if held else None
        if other == check_in.issuer or latest is None or not _in_lease(latest, now):
            continue
        for operator in named:
            if operator in latest.operators:
                alert = {"code": "operator-claimed-twice", "claimed": operator, "ois": check_in.issuer}
                found.append(alert | {"other": other})
    return found


def _last_used(held: list[HeldCheckIn]) -> str | None:
    """SB-0580: the endpoint last used with success, from the latest check-in held that records one."""
    return next((one.last_used for one in reversed(held) if one.last_used is not None), None)


def endpoints_changed(
    state: ClientState, check_in: CheckIn, now: int
) -> tuple[dict[str, object] | None, faults.OwedReport | None]:
    """SB-0580, SB-0581: the alert and the `endpoints-changed` report for an endpoint not seen from that OIS."""
    held = state.check_ins.get(check_in.issuer, [])
    if not held:
        return None, None  # no earlier check-in is held from it
    seen = {endpoint for one in held for endpoint in one.endpoints}
    new = [endpoint for endpoint in check_in.endpoints if endpoint not in seen]
    if not new:
        return None, None  # SB-0581: it only drops an endpoint, or brings back one seen
    target = _last_used(held) or held[-1].endpoints[0]
    signed = faults.build_fault_report(
        state, check_in.issuer, check_in.binding, "endpoints-changed", now, endpoints=check_in.endpoints
    )
    alert = {"code": "endpoints-changed", "ois": check_in.issuer, "endpoints": new}
    return alert, faults.OwedReport(faults.address(target), signed)


def record(state: ClientState, check_in: CheckIn, sent: HttpResponse, now: int) -> None:
    """SB-0569, SB-0572, SB-0151, SB-0579: keep the check-in and its `jti`; a check-out ends the lease at once."""
    state.replay[check_in.jti] = now
    if check_in.check_out:
        held = state.check_ins.get(check_in.issuer, [])
        ended = [now if one.lease_until is None else min(now, one.lease_until) for one in held]
        held[:] = [dataclasses.replace(one, lease_until=end) for one, end in zip(held, ended)]
        return
    state.check_ins.setdefault(check_in.issuer, []).append(
        HeldCheckIn(
            endpoints=check_in.endpoints,
            operators=tuple(operator["id"] for operator in check_in.operators),  # type: ignore[misc]
            lease_until=check_in.lease_until,
            raw=check_in.raw,
            versions=tuple(check_in.signed.claims["versions"]),
            receipt=sent.body.decode("ascii"),
            certificate=jose.sha256_b64url(check_in.signed.x5c[0]),
        )
    )
