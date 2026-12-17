"""Whether a compliance certificate counts, for one OIS, under one list (section 4, SB-0420 to SB-0425)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from . import jose, params, pki, schemas, versions
from .trust import Copy, Trust

TYP = "sb-compliance+jwt"

_SCHEMA = "messages/compliance.json"

# Why a certificate does not count. For the log only: the refusal never says (SB-0432).
REASONS: tuple[str, ...] = (
    "form",  # SB-0421: not a compact JWS of the typ, or an algorithm that is not allowed
    "schema",  # SB-0421, SB-0411
    "tester",  # SB-0420
    "signer",  # SB-0421: the certificate check, through a CA the tester entry names
    "signature",  # SB-0421
    "subject",  # SB-0422
    "ca",  # SB-0422
    "dates",  # SB-0423
    "versions",  # SB-0425
    "no-revocation-list",  # SB-0424
    "revoked",  # SB-0424
)


@dataclass(frozen=True)
class Judged:
    """A compliance certificate judged for one list: whether it counts, why not, and what the check read."""

    counts: bool
    reasons: tuple[str, ...]  # every check it fails, once its form and schema pass
    statement: Copy | None  # the statement whose testers were read (SB-0420)
    revocations: Copy | None  # the tester's revocation list (SB-0424)
    signers: tuple[pki.Checked, ...]  # the certificate checks made, for the CRLs they consulted


def _read(raw: object) -> tuple[jose.Signed | None, str | None]:
    """SB-0421: a compact JWS of typ sb-compliance+jwt, with an allowed algorithm, valid against its schema."""
    try:
        signed = jose.parse(raw)  # type: ignore[arg-type]
    except jose.Malformed:
        return None, "form"
    if signed.header.get("typ") != TYP or not jose.alg_allowed(signed):
        return None, "form"
    if schemas.errors(_SCHEMA, signed.claims):
        return None, "schema"
    return signed, None


def _recognized_by(trust: Trust, authority: str, tester: str) -> str | None:
    """SB-0420: the authority whose statement names the tester: that of the list's state, and no other."""
    return authority if trust.tester_entry(authority, tester) is not None else None


def _in_date(claims: Mapping[str, object], now: int) -> bool:
    """SB-0423, SB-0153: valid from `nbf` to `exp`, with the leeway of P-01 on both ends."""
    leeway = params.CLOCK_WINDOW_S
    return claims["nbf"] - leeway <= now <= claims["exp"] + leeway  # type: ignore[operator]


def _withdrawal(trust: Trust, recognized: str, claims: Mapping[str, object]) -> tuple[Copy | None, str | None]:
    """SB-0424: the tester's revocation list, held and counting now under the statement that names the tester,
    must not name the certificate."""
    revocations = trust.tester_revocations(recognized, claims["iss"])  # type: ignore[arg-type]
    if revocations is None:
        return None, "no-revocation-list"
    withdrawn = claims["jti"] in (revocations.claims.get("jtis") or ())  # type: ignore[operator]
    return revocations, "revoked" if withdrawn else None


def judge(
    raw: object, *, ois: str, ois_path: Sequence[bytes], sb_ver: object, authority: str, trust: Trust
) -> Judged:
    """SB-0420 to SB-0425: whether a compliance certificate counts for the OIS of a check-in, under one list.

    `authority` is the authority whose data-client list sets the policy (SB-0517), `ois_path` the path of the
    check-in's signing certificate, `sb_ver` the check-in's own version; the time is that of the view of `trust`.
    """
    signed, unreadable = _read(raw)
    if signed is None:
        return Judged(False, (unreadable,), None, None, ())  # type: ignore[arg-type]
    claims, now, reasons = signed.claims, trust.holdings.now, []
    tester: str = claims["iss"]
    statement = trust.statement(authority)
    recognized = _recognized_by(trust, authority, tester)
    demands = trust.tester_demands(recognized, tester) if recognized is not None else None
    checked = None
    if demands is None:
        reasons.append("tester")
    else:
        checked = pki.check(signed.x5c, demands, trust.crls, trust.holdings.profile, now)
        if not checked.ok or not jose.thumbprint_ok(signed):  # SB-0421, SB-0137
            reasons.append("signer")
    if not jose.signature_ok(signed):
        reasons.append("signature")
    if claims["sub"] != ois:
        reasons.append("subject")
    if not pki.runs_through(ois_path, claims["ca"]):
        reasons.append("ca")
    if not _in_date(claims, now):
        reasons.append("dates")
    if not any(versions.same(version, sb_ver) for version in claims["versions"]):
        reasons.append("versions")
    revocations, withdrawn = _withdrawal(trust, recognized, claims) if recognized is not None else (None, None)
    if withdrawn is not None:
        reasons.append(withdrawn)
    standing = trust.standing(revocations, recognized) if revocations is not None else None
    signers = [checked, standing.signer if standing is not None else None]
    if statement is not None:
        signers.append(trust.standing(statement).signer)
    return Judged(not reasons, tuple(reasons), statement, revocations, tuple(s for s in signers if s is not None))
