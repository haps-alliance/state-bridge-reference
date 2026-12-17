"""What comes back for a query, before its content is looked at (SB-5615, SB-5616, SB-5621, SB-0690 to SB-0692,
SB-0152, SB-0916, SB-0917, SB-0938): an error, signed or not, or the answer expected, checked in the fixed order
that names the fault report: the message expected, its signature and certificate, its signer and the endpoint it
came from, then its audience, its binding and its time.

An answer and a signed error are held to their binding to the request, never to the replay record (SB-0152).
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from .. import codes, faults, jose, params, pki, responses, schemas, versions
from ..http import JOSE, PROBLEM_JSON, HttpResponse
from ..ois.errors import PROBLEM_TYP
from ..trust import Listing, Trust
from .state import ClientState, HeldCheckIn
from .steps import level_demands

MALFORMED, SIGNATURE, SIGNER, REQUEST, CONTENT, LEVEL = (
    "malformed",
    "signature-invalid",
    "signer-mismatch",
    "request-mismatch",
    "content-invalid",
    "level-not-met",
)

_ENDPOINT = re.compile(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*)://(?P<host>[^/:?#]+)(?::(?P<port>[0-9]*))?(?P<path>[^?#]*)")
_HTTPS_PORT = 443
_PROBLEM_SCHEMA = "messages/problem.json"
_UNSIGNED_SCHEMA = "common/unsigned-problem.json"
_PROBLEM_PREFIX = "urn:sb:problem:"

Apart = Callable[[tuple], bool]  # whether a schema failure, by where it sits in the claims, is a payload's


class Failed(Exception):
    """A response fails a check: the fault-report code of the first failure (SB-5616)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Exchange:
    """A request the client sent, the OIS it sent it to, and where the response came from."""

    sent: jose.Signed  # the client's own request
    answered_from: str
    held: HeldCheckIn | None  # the latest check-in the client holds from the OIS it asked (SB-0126, SB-0569)
    ois: str  # the OIS it asked (SB-0692, SB-0602)


def _base(address: str) -> str:
    """SB-0692: an endpoint as it is compared (RFC 3986, section 6.2): two are the same when they differ only in the
    case of the host (and of the scheme), an explicit port 443, or a closing slash."""
    parts = _ENDPOINT.fullmatch(address)
    if parts is None:
        return address.rstrip("/")
    scheme, port = parts["scheme"].lower(), parts["port"]
    named = f":{int(port)}" if port and not (scheme == "https" and int(port) == _HTTPS_PORT) else ""
    return f"{scheme}://{parts['host'].lower()}{named}{parts['path'].rstrip('/')}"


def _asked(state: ClientState, audience: str, answered_from: str) -> str:
    """SB-0692, SB-0602: the OIS the client asked is the one whose latest check-in names the endpoint the request was
    posted to, the request's audience first among several; with no such check-in held, the request's audience."""
    named = [
        ois
        for ois, held in state.check_ins.items()
        if held and _base(answered_from) in [_base(endpoint) for endpoint in held[-1].endpoints]
    ]
    return audience if audience in named or not named else named[0]


def exchange(state: ClientState, request: str, answered_from: str) -> Exchange:
    """The request as the client signed it, with the OIS it asked and the check-in it holds from that OIS."""
    sent = jose.parse(request)
    ois = _asked(state, sent.claims["aud"], answered_from)
    held = state.check_ins.get(ois) or []
    return Exchange(sent, answered_from, held[-1] if held else None, ois)


def is_unsigned_error(response: HttpResponse) -> bool:
    """SB-0901: an unsigned error comes as `application/problem+json`."""
    return response.content_type == PROBLEM_JSON


def is_signed_error(response: HttpResponse) -> bool:
    """SB-0906: a signed error comes as `application/jose`, with the typ of a signed error."""
    return response.content_type == JOSE and responses.typ_of(response.body) == PROBLEM_TYP


def _no_payload(_path: tuple) -> bool:
    return False


def expected(
    state: ClientState, response: HttpResponse, typ: str, schema: str, status: int | None, apart: Apart = _no_payload
) -> jose.Signed:
    """SB-5615, SB-5621: the response is the message expected: its content type, its status, its header, its
    `sb_ver`, a core major the client supports, and its claims against their schema, the payloads set apart
    (SB-0695, SB-0742)."""
    if response.content_type != JOSE or (status is not None and response.status != status):
        raise Failed(MALFORMED)
    try:
        signed = jose.parse(response.body.decode("ascii"))
    except (UnicodeDecodeError, jose.Malformed) as exc:
        raise Failed(MALFORMED) from exc
    if signed.header.get("typ") != typ or not jose.alg_allowed(signed):
        raise Failed(MALFORMED)
    if not versions.supports(state.supported_versions, signed.claims.get("sb_ver")):
        raise Failed(MALFORMED)  # an `sb_ver` that fails its schema, or a core major the client does not support
    if any(not apart(path) for path, _why in schemas.failures(schema, signed.claims)):
        raise Failed(MALFORMED)
    return signed


def _signature(trust: Trust, signed: jose.Signed, now: int) -> None:
    """SB-0690, SB-0137, SB-0257, SB-0258: the thumbprint, the signer's certificate, under the anchors of the state
    its ID names, then the signature."""
    signer: str = signed.claims["iss"]
    demands = pki.Demands(issuer=signer, anchors=pki.anchors_for_participant(trust.holdings, signer))
    if not jose.thumbprint_ok(signed):
        raise Failed(SIGNATURE)
    if not pki.check(signed.x5c, demands, trust.crls, trust.holdings.profile, now).ok:
        raise Failed(SIGNATURE)
    if not jose.signature_ok(signed):
        raise Failed(SIGNATURE)


def _signer(signed: jose.Signed, asked: Exchange) -> None:
    """SB-0692: signed by the OIS that checked in, and come from an endpoint of its check-in."""
    held = asked.held
    if held is None or signed.claims["iss"] != asked.ois:
        raise Failed(SIGNER)
    if _base(asked.answered_from) not in [_base(endpoint) for endpoint in held.endpoints]:
        raise Failed(SIGNER)


def _binding(state: ClientState, signed: jose.Signed, asked: Exchange, now: int) -> None:
    """SB-0691, SB-0152: addressed to the client, bound to its request by `jti` and SHA-256, and issued within
    30 s (P-01) of its clock."""
    claims = signed.claims
    bound: Mapping[str, object] = claims["request"]
    ours = {"jti": asked.sent.claims["jti"], "sha256": jose.sha256_b64url(asked.sent.raw.encode("ascii"))}
    if claims["aud"] != state.own_id or bound.get("jti") != ours["jti"] or bound.get("sha256") != ours["sha256"]:
        raise Failed(REQUEST)
    if abs(now - claims["iat"]) > params.CLOCK_WINDOW_S:
        raise Failed(REQUEST)


def authentic(state: ClientState, trust: Trust, signed: jose.Signed, asked: Exchange, now: int) -> None:
    """SB-5616: after the message expected, in order: the signature and the certificate, the signer and the
    endpoint, then the audience, the binding and the time; the first failure is the one reported."""
    _signature(trust, signed, now)
    _signer(signed, asked)
    _binding(state, signed, asked, now)


def below_level(state: ClientState, trust: Trust, signed: jose.Signed, asked: Exchange) -> tuple[Listing, ...]:
    """SB-5623, SB-0748, SB-0245: the lists that name the client whose level the signing certificate of an answer
    does not meet, tested list by list as step 3 of a check-in tests (SB-0558); none when it is the certificate the
    OIS checked in with, whose level was judged then, or one already reported."""
    thumbprint = jose.sha256_b64url(signed.x5c[0])
    if asked.held is not None and asked.held.certificate == thumbprint:
        return ()
    if thumbprint in state.level_reported.get(asked.ois, ()):
        return ()
    holdings, issuer = trust.holdings, signed.claims["iss"]
    below = []
    for listing in trust.listings(state.own_id):
        demands = level_demands(trust, issuer, listing)
        if not pki.check(signed.x5c, demands, trust.crls, holdings.profile, holdings.now).ok:
            below.append(listing)
    return tuple(below)


def level_report(
    state: ClientState, asked: Exchange, response: HttpResponse, signed: jose.Signed, below: tuple[Listing, ...], now: int
) -> faults.OwedReport | None:
    """SB-5623, SB-0933: the one `level-not-met` fault report owed for a certificate, naming in its `detail` the
    authorities whose minimum it does not meet; the certificate is remembered once the report is owed."""
    authorities = list(dict.fromkeys(listing.authority for listing in below))
    owed = report(state, asked, response, LEVEL, now, "Level not met for: " + ", ".join(authorities))
    if owed is not None:
        state.level_reported.setdefault(asked.ois, set()).add(jose.sha256_b64url(signed.x5c[0]))
    return owed


def _error(problem: Mapping[str, object], status: int, signed: bool) -> dict[str, object]:
    """SB-0916, SB-0917: an error as the client acts on it: its code, its status and its class. One whose status
    is not the response's, whose code this version lists with another status, or that comes unsigned with a code V0
    sends only signed, is not the error it claims to be. A 429 or a 503 that comes signed is taken like any signed
    error: once it passes the checks of SB-0152."""
    code = str(problem["type"])[len(_PROBLEM_PREFIX):]
    if problem["status"] != status or not codes.status_fits(code, status):
        raise Failed(MALFORMED)
    if not signed and code in codes.SIGNED_ONLY:  # SB-0917: not the error it claims to be
        raise Failed(MALFORMED)
    return {"code": code, "status": status, "class": codes.error_class(code, status), "signed": signed}


def unsigned_error(response: HttpResponse) -> dict[str, object]:
    """SB-0901, SB-0916, SB-0917: an unsigned error, which nothing can verify, as the client acts on it; a body
    that is not one fails as not the message expected."""
    try:
        problem = json.loads(response.body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise Failed(MALFORMED) from exc
    if schemas.errors(_UNSIGNED_SCHEMA, problem):
        raise Failed(MALFORMED)
    return _error(problem, response.status, False)


def signed_error(
    state: ClientState, trust: Trust, response: HttpResponse, asked: Exchange, now: int
) -> dict[str, object]:
    """SB-0152, SB-0906: a signed error checked as the answer it stands in for, in the same order; the first check
    it fails is raised, for the client's log alone (SB-0938)."""
    signed = expected(state, response, PROBLEM_TYP, _PROBLEM_SCHEMA, None)
    problem: Mapping[str, object] = signed.claims["problem"]
    found = _error(problem, response.status, True)
    authentic(state, trust, signed, asked, now)
    return found | {"problem": dict(problem), "relied_on": signed.claims.get("relied_on")}


def report_base(asked: Exchange) -> str | None:
    """SB-0697: the base the fault report goes under, one of the check-in of the OIS that checked in: the endpoint
    last used with success when that check-in names it, else its first endpoint; None with no check-in held."""
    held = asked.held
    if held is None or not held.endpoints:
        return None
    return held.last_used if held.last_used in held.endpoints else held.endpoints[0]


def report(
    state: ClientState, asked: Exchange, response: HttpResponse, code: str, now: int, detail: str | None = None
) -> faults.OwedReport | None:
    """SB-0697, SB-0930, SB-0933: the signed fault report owed about an answer, to the OIS that checked in, naming
    the answer by its `jti` and SHA-256; none when its `jti` cannot be read or no check-in gives an address."""
    jti, base = responses.readable_jti(response.body), report_base(asked)
    if jti is None or base is None:
        return None
    about = {"jti": jti, "sha256": jose.sha256_b64url(response.body)}
    signed = faults.build_fault_report(state, asked.ois, about, code, now, detail=detail)
    return faults.OwedReport(faults.address(base), signed)
