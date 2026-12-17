"""The check-in on the OIS's side: the check-ins it owes, the messages it sends, and its check of a receipt.

SB-0540 to SB-0548 and SB-0574 to SB-0577 for what is owed and sent; SB-0564 and SB-0566 to SB-0568 for the receipt.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from .. import codes, faults, geo, jose, params, payloads, pki, responses, schemas, versions
from ..http import JOSE, PROBLEM_JSON, HttpResponse
from ..trust import Listing, Trust, address_ok
from .errors import PROBLEM_TYP
from .state import Fleet, OisState

CHECK_IN_TYP = "sb-check-in+jwt"
RECEIPT_TYP = "sb-check-in-receipt+jwt"
CHECK_IN_PATH = "/statebridge/v0/check-ins"  # SB-0573

ACCEPTED, DISCARDED, UNSIGNED = "accepted", "discarded", "unsigned-error"

_RECEIPT_SCHEMA = "messages/check-in-receipt.json"
_PROBLEM_SCHEMA = "messages/problem.json"
_UNSIGNED_SCHEMA = "common/unsigned-problem.json"
_PROBLEM_PREFIX = "urn:sb:problem:"
_FLAGGED = ("required", "warn")


@dataclass(frozen=True)
class Owed:
    """One check-in the OIS owes a data client (SB-0540, SB-0574)."""

    client: str
    addresses: tuple[str, ...]  # the check-in address of each list entry naming it, tried in turn (SB-0574)
    operators: tuple[str, ...]  # SB-0544
    compliance: bool  # a list naming it requires or flags a compliance certificate (SB-0430, SB-0542)
    version: Mapping[str, object] | None  # the version it is written in (SB-0548, SB-1321); None when the OIS
    # supports no version at all
    alert: str | None = None  # for the OIS's own team: the client with which it has no version in common (13.20)


@dataclass(frozen=True)
class ReceiptChecked:
    """What became of the response to a check-in: a receipt, or an error received in its place."""

    outcome: str  # "accepted", "discarded", or "unsigned-error" for an unsigned refusal, which nothing can verify
    code: str | None  # the problem code of an error, signed and accepted or unsigned
    reason: str | None  # for a discarded message, the first check it fails, as section 9 names it
    report: faults.OwedReport | None  # the fault report owed about a discarded receipt (SB-0567)


class _Failed(Exception):
    """A response fails a check: the fault-report code of the first failure (SB-5616)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


# The check-ins owed


def _has_traffic(fleet: Fleet, operator: str, shapes: Sequence[payloads.Polygon], now: int) -> bool:
    """SB-0540, SB-0544: a flight of the operator inside, or a cooperative zone of it, current or superseded and
    not yet ended, intersecting, one region, taken as its own shape."""
    for position in fleet.positions:
        if position.operator == operator and any(geo.inside(position.point, shape) for shape in shapes):
            return True
    for area in fleet.areas:
        if area.operator != operator or now > area.ends_at:
            continue
        if any(geo.intersects(area.outline, shape) for shape in shapes):
            return True
    return False


def _region_shapes(trust: Trust, listing: Listing) -> list[tuple[payloads.Polygon, ...]]:
    """SB-0540, SB-0537: the shape of each region the list covers for the client, in its state's current version."""
    current = trust.current_map(listing.authority)
    if current is None:
        return []
    return [current.shapes[region] for region in listing.regions if region in current.shapes]


def _operators(trust: Trust, fleet: Fleet, listings: Sequence[Listing], now: int) -> tuple[str, ...]:
    """SB-0544: the operators the OIS answers for that have traffic in a region some list covers for the client."""
    regions = [shapes for listing in listings for shapes in _region_shapes(trust, listing)]
    found = []
    for picture in fleet.operators:
        if any(_has_traffic(fleet, picture.id, shapes, now) for shapes in regions):
            found.append(picture.id)
    return tuple(dict.fromkeys(found))


def _core_order(version: Mapping[str, object]) -> tuple[int, ...]:
    """The order of two versions: their core, major then minor."""
    return tuple(int(part) for part in str(version["core"]).split("."))


def _written(version: Mapping[str, object]) -> Mapping[str, object]:
    """The core and profiles of a manifest entry or a supported version, without status or sunset."""
    return {key: version[key] for key in ("core", "profiles") if key in version}


def _version(
    state: OisState, client: str, listings: Sequence[Listing], now: int
) -> tuple[Mapping[str, object] | None, str | None]:
    """SB-0548, SB-1321, SB-0561: the version a check-in is written in, and the alert owed to the OIS's own team.

    The highest version of the client's latest manifest, not past its sunset, that the OIS supports and lists in its
    check-in; with none before its sunset, the highest the OIS supports, past its sunset though it is; with none
    at all, the highest the OIS itself supports. In the last two cases the client will refuse the check-in
    (SB-0561) and the alert says that the OIS has no version in common with it (design 13.20).
    """
    manifest = state.manifests.get(client)
    if manifest is None:  # the first time: the starting copy of one of its list entries
        manifest = next((listing.entry.get("versions") for listing in listings), None)  # type: ignore[assignment]
    shared = [
        entry
        for entry in (manifest if isinstance(manifest, (list, tuple)) else ())
        if any(versions.same(entry, version) for version in state.supported_versions)
    ]
    open_ = [entry for entry in shared if entry.get("sunset") is None or entry["sunset"] > now]
    if open_:
        return _written(max(open_, key=_core_order)), None
    alert = f"no version in common with client {client}"
    if shared:
        return _written(max(shared, key=_core_order)), alert
    own = max(state.supported_versions, key=_core_order, default=None)
    return (_written(own) if own is not None else None), alert


def _flags_compliance(listing: Listing) -> bool:
    """SB-0430: the list, or for an entity's list the one that names the entity, requires or flags compliance."""
    return listing.ois_policy is not None and listing.ois_policy.get("compliance") in _FLAGGED


def owed(state: OisState, checked_in: Iterable[str], now: int) -> tuple[tuple[Owed, ...], tuple[str, ...]]:
    """SB-0540, SB-0544, SB-0574 to SB-0577: one check-in for each client with traffic in its regions, and a
    check-out for each client checked in with that is owed none any more; a check-in whose client has no version
    in common with the OIS carries the alert for its team."""
    trust = state.trust.at(now)
    found = []
    for client in trust.clients():
        listings = trust.listings(client)
        operators = _operators(trust, state.fleet, listings, now)
        if not operators:
            continue
        addresses = dict.fromkeys(listing.entry["check_in"] for listing in listings)
        flagged = any(_flags_compliance(listing) for listing in listings)
        version, alert = _version(state, client, listings, now)
        found.append(Owed(client, tuple(addresses), operators, flagged, version, alert))  # type: ignore[arg-type]
    kept = {one.client for one in found}
    return tuple(found), tuple(client for client in dict.fromkeys(checked_in) if client not in kept)


# The messages the OIS sends


def _envelope(state: OisState, client: str, sb_ver: Mapping[str, object], now: int) -> dict[str, object]:
    """The claims every message carries (SB-0139, SB-0542)."""
    return {"iss": state.own_id, "aud": client, "iat": now, "jti": state.new_id(), "sb_ver": dict(sb_ver)}


def build_check_in(
    state: OisState,
    owed: Owed,
    endpoints: Sequence[str],
    contacts: Mapping[str, object],
    compliance: Sequence[str],
    now: int,
) -> str:
    """SB-0541 to SB-0548, SB-0430: a signed check-in, with a lease of P-18, in a version of the client's manifest."""
    if owed.version is None:
        raise ValueError("the OIS supports no version (SB-0548)")
    if not 1 <= len(endpoints) <= params.MAX_ENDPOINTS or not all(address_ok(endpoint) for endpoint in endpoints):
        raise ValueError("endpoints that break the rule of SB-0546")
    claims = _envelope(state, owed.client, owed.version, now)
    claims["lease_until"] = now + params.LEASE_S  # SB-0543
    claims["endpoints"] = list(endpoints)
    claims["versions"] = [dict(version) for version in state.supported_versions]
    if owed.compliance and compliance:
        claims["credentials"] = list(compliance)
    claims["operators"] = [{"id": operator} for operator in owed.operators]
    claims["contacts"] = dict(contacts)
    return jose.sign(claims, CHECK_IN_TYP, state.key, state.x5c)


def build_check_out(state: OisState, client: str, now: int) -> str:
    """SB-0577: a check-in carrying `check_out` true and only the claims every message carries."""
    claims = _envelope(state, client, {"core": params.SPEC_CORE}, now)
    claims["check_out"] = True
    return jose.sign(claims, CHECK_IN_TYP, state.key, state.x5c)


# The check of a receipt


def _expected(state: OisState, response: HttpResponse, typ: str, schema: str) -> jose.Signed:
    """SB-0566, decision 0055 point 2: the message expected: its header, its `sb_ver`, its claims' schema."""
    if response.content_type != JOSE:
        raise _Failed("malformed")
    try:
        signed = jose.parse(response.body.decode("ascii"))
    except (UnicodeDecodeError, jose.Malformed) as exc:
        raise _Failed("malformed") from exc
    if signed.header.get("typ") != typ or not jose.alg_allowed(signed):
        raise _Failed("malformed")
    if not versions.supports(state.supported_versions, signed.claims.get("sb_ver")):
        raise _Failed("malformed")  # an `sb_ver` that fails its schema, or a core major the OIS does not support
    if schemas.errors(schema, signed.claims):
        raise _Failed("malformed")
    return signed


def _signer_passes(trust: Trust, signed: jose.Signed) -> bool:
    """SB-0566, SB-0257, SB-0247, SB-0245: the signer's certificate, in the terms of one list that names it; a
    signer that no list names is held to the anchors of the state its ID names alone."""
    signer: str = signed.claims["iss"]
    listings = trust.listings(signer)
    if listings:
        return any(trust.check_client(listing, signed.x5c).ok for listing in listings)
    holdings = trust.holdings
    demands = pki.Demands(issuer=signer, anchors=pki.anchors_for_participant(holdings, signer))
    return pki.check(signed.x5c, demands, trust.crls, holdings.profile, holdings.now).ok


def _authentic(state: OisState, trust: Trust, signed: jose.Signed, check_in: jose.Signed, now: int) -> None:
    """SB-0566, SB-5616: the signature and certificate, the signer, then the audience, the binding and the time."""
    if not jose.thumbprint_ok(signed) or not _signer_passes(trust, signed) or not jose.signature_ok(signed):
        raise _Failed("signature-invalid")
    claims = signed.claims
    if claims["iss"] != check_in.claims["aud"]:
        raise _Failed("signer-mismatch")
    binding = {"jti": check_in.claims["jti"], "sha256": jose.sha256_b64url(check_in.raw.encode("ascii"))}
    bound = claims["request"]
    if claims["aud"] != state.own_id or bound.get("jti") != binding["jti"] or bound.get("sha256") != binding["sha256"]:
        raise _Failed("request-mismatch")
    if abs(now - claims["iat"]) > params.CLOCK_WINDOW_S:  # SB-0150
        raise _Failed("request-mismatch")


def _content(receipt: Mapping[str, object], check_in: Mapping[str, object]) -> None:
    """SB-0564: the lease end and the operators are the check-in's, the operators compared as whole entries, each with
    the `freshness_s` the check-in gave it, in any order; a check-out's receipt gives its own `iat` as its lease end
    and names no operators."""
    named = _entries(receipt.get("operators", ()))  # type: ignore[arg-type]
    if check_in.get("check_out") is True:
        if receipt["lease_until"] != receipt["iat"] or named:
            raise _Failed("content-invalid")
        return
    asked = _entries(check_in["operators"])  # type: ignore[arg-type]
    if receipt["lease_until"] != check_in["lease_until"] or named != asked:
        raise _Failed("content-invalid")


def _entries(operators: Sequence[Mapping[str, object]]) -> list[str]:
    """Operator entries as whole values, in one order: each entry as the canonical text of its members."""
    return sorted(json.dumps(entry, sort_keys=True, separators=(",", ":")) for entry in operators)


def _fault_address(posted_to: str) -> str | None:
    """SB-0567: under the base of the address the check-in went to, which is that address less the check-in path."""
    if not posted_to.endswith(CHECK_IN_PATH):
        return None  # not a check-in address (SB-0567, SB-0573): there is no base to report under
    return faults.address(posted_to[: -len(CHECK_IN_PATH)])


def _unsigned(response: HttpResponse) -> ReceiptChecked:
    """SB-0549, SB-0916: an unsigned error is no receipt and proves nothing; the OIS acts on it by its class."""
    try:
        problem = json.loads(response.body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return ReceiptChecked(DISCARDED, None, "malformed", None)
    if schemas.errors(_UNSIGNED_SCHEMA, problem) or problem["status"] != response.status:
        return ReceiptChecked(DISCARDED, None, "malformed", None)
    return ReceiptChecked(UNSIGNED, problem["type"][len(_PROBLEM_PREFIX):], None, None)


def _signed_error(
    state: OisState, trust: Trust, response: HttpResponse, check_in: jose.Signed, now: int
) -> ReceiptChecked:
    """SB-0566, SB-0152, SB-0938: a signed error is checked as the receipt it stands in for; one that fails is
    discarded and logged, and no fault report is sent about it."""
    try:
        signed = _expected(state, response, PROBLEM_TYP, _PROBLEM_SCHEMA)
        problem: Mapping[str, object] = signed.claims["problem"]
        code = str(problem["type"])[len(_PROBLEM_PREFIX):]
        if problem["status"] != response.status:
            raise _Failed("malformed")
        if code in codes.ERROR_CODES and codes.ERROR_CODES[code][0] != response.status:  # SB-0917
            raise _Failed("malformed")
        _authentic(state, trust, signed, check_in, now)
    except _Failed as failed:
        return ReceiptChecked(DISCARDED, None, failed.code, None)
    return ReceiptChecked(ACCEPTED, code, None, None)


def check_receipt(state: OisState, sent: str, posted_to: str, response: HttpResponse, now: int) -> ReceiptChecked:
    """SB-0564, SB-0566 to SB-0568: accept the receipt of a check-in the OIS sent, or the signed error received in
    its place, or discard it, with the fault report owed about a receipt; `state` takes an accepted receipt."""
    trust = state.trust.at(now)
    check_in = jose.parse(sent)
    if response.content_type == PROBLEM_JSON:
        return _unsigned(response)
    if responses.typ_of(response.body) == PROBLEM_TYP:
        return _signed_error(state, trust, response, check_in, now)
    try:
        if response.status != 200:
            raise _Failed("malformed")
        signed = _expected(state, response, RECEIPT_TYP, _RECEIPT_SCHEMA)
        _authentic(state, trust, signed, check_in, now)
        _content(signed.claims, check_in.claims)
    except _Failed as failed:
        jti, to = responses.readable_jti(response.body), _fault_address(posted_to)
        if jti is None or to is None:  # SB-0933: nothing to name, or nowhere to send: the rejection is logged
            return ReceiptChecked(DISCARDED, None, failed.code, None)
        about = {"jti": jti, "sha256": jose.sha256_b64url(response.body)}
        report = faults.build_fault_report(state, check_in.claims["aud"], about, failed.code, now)
        return ReceiptChecked(DISCARDED, None, failed.code, faults.OwedReport(to, report))
    client: str = check_in.claims["aud"]
    state.receipts[client] = tuple(operator["id"] for operator in signed.claims.get("operators", ()))  # SB-0671
    state.receipt_times[client] = signed.claims["iat"]  # SB-5600: the last time both sides know the operators
    state.manifests[client] = tuple(signed.claims["versions"])  # SB-0568
    return ReceiptChecked(ACCEPTED, None, None, None)
