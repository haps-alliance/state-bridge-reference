"""Every refusal of an OIS as section 9 writes it: unsigned until the sender is known, signed after."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence

from .. import codes, jose, params
from ..http import JOSE, PROBLEM_JSON, HttpResponse
from ..state import Signer

__all__ = ["JOSE", "PROBLEM_JSON", "PROBLEM_TYP", "Refused", "signed", "unsigned"]

PROBLEM_TYP = "sb-problem+jwt"

_PREFIX = "urn:sb:problem:"
_TITLES = {
    "request-too-large": "Body too large",
    "rate-limited": "Rate limited",
    "unavailable": "Overloaded",
    "malformed": "Malformed request",
    "unsupported-version": "Version not supported",
    "clock-skew": "Clock skew",
    "unauthenticated": "Not authenticated",
    "too-complex": "Request too complex",
    "credential-invalid": "No valid authorization chain",
    "scope-not-granted": "Scope not granted",
    "area-outside-scope": "Area outside scope",
    "ois-not-authorized": "OIS not authorized",
    "ois-blocked": "OIS blocked",
}


class Refused(Exception):
    """A message refused: the gate, or the step of a check-in, that refuses it, the code, and what it carries."""

    def __init__(
        self,
        gate: int | None,
        code: str,
        *,
        signed: bool = False,
        versions: Sequence[Mapping[str, object]] | None = None,
        time: int | None = None,
        retry_after: int | None = None,
        rejected: Sequence[Mapping[str, object]] | None = None,
    ) -> None:
        super().__init__(code)
        self.gate, self.code, self.signed = gate, code, signed
        self.versions, self.time, self.retry_after, self.rejected = versions, time, retry_after, rejected

    @property
    def status(self) -> int:
        """SB-0914: the code's one HTTP status."""
        return codes.ERROR_CODES[self.code][0]


def _problem(refusal: Refused) -> dict[str, object]:
    """SB-0901, SB-0906: the problem details of a refusal, with only what its code carries."""
    problem: dict[str, object] = {
        "type": _PREFIX + refusal.code,
        "status": refusal.status,
        "title": _TITLES[refusal.code],
    }
    if refusal.versions is not None:
        problem["versions"] = [dict(version) for version in refusal.versions]
    if refusal.time is not None:
        problem["time"] = refusal.time
    if refusal.rejected is not None:
        problem["rejected"] = [dict(item) for item in refusal.rejected]
    return problem


def unsigned(refusal: Refused) -> HttpResponse:
    """SB-0622, SB-0901, SB-0908: an unsigned error, with a Retry-After header for a 429."""
    headers = {} if refusal.retry_after is None else {"Retry-After": str(refusal.retry_after)}
    body = json.dumps(_problem(refusal), separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return HttpResponse(refusal.status, headers, PROBLEM_JSON, body)


def signed(
    refusal: Refused,
    state: Signer,
    client: str,
    request: Mapping[str, str],
    relied_on: Mapping[str, object],
    now: int,
) -> HttpResponse:
    """SB-0623, SB-0906, SB-0907: a signed error, bound to the request, with what the decision relied on."""
    claims = {
        "iss": state.own_id,
        "aud": client,
        "iat": now,
        "jti": state.new_id(),
        "sb_ver": {"core": params.SPEC_CORE},
        "request": dict(request),
        "relied_on": dict(relied_on),
        "problem": _problem(refusal),
    }
    body = jose.sign(claims, PROBLEM_TYP, state.key, state.x5c)
    return HttpResponse(refusal.status, {}, JOSE, body.encode("ascii"))
