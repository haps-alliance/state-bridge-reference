"""Step 6 of the figure (section 4, SB-0400 to SB-0432): the OIS policy of each list that names the client."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from .. import compliance, pki
from ..ois.errors import Refused
from ..relied import Consulted
from ..trust import Listing, Trust
from .steps import CheckIn

BLOCKED, LEVEL, UNCERTIFIED = "blocked", "level", "compliance"

_REQUIRED, _WARN = "required", "warn"


@dataclass(frozen=True)
class Verdict:
    """What one list says of a check-in (the table of section 4)."""

    listing: Listing
    refused: str | None  # None when the list allows the check-in; else why it does not
    marked: bool  # SB-0402: allowed under `warn` with no valid compliance certificate
    judged: tuple[compliance.Judged, ...]  # each compliance certificate checked for this list

    @property
    def allows(self) -> bool:
        """SB-0405: the list allows the check-in."""
        return self.refused is None


def _mode(listing: Listing) -> str | None:
    """SB-0400, SB-0517: the compliance mode of the list, an entity's list read with that of the list naming it."""
    policy = listing.ois_policy
    return policy.get("compliance") if policy is not None else None  # type: ignore[return-value]


def _blocks(listing: Listing, ois: str) -> bool:
    """SB-0404: the list's `blocked` names the OIS."""
    return listing.ois_policy is not None and ois in (listing.ois_policy.get("blocked") or ())  # type: ignore[operator]


def _certificates(
    trust: Trust, check_in: CheckIn, listing: Listing, checked: pki.Checked
) -> tuple[compliance.Judged, ...]:
    """SB-0420 to SB-0425: each compliance certificate the check-in carries, judged for this list."""
    return tuple(
        compliance.judge(
            raw,
            ois=check_in.issuer,
            ois_path=checked.path,
            sb_ver=check_in.signed.claims["sb_ver"],
            authority=listing.authority,
            trust=trust,
        )
        for raw in check_in.credentials
    )


def verdict(trust: Trust, check_in: CheckIn, listing: Listing, checked: pki.Checked | None) -> Verdict:
    """SB-0431, SB-0401 to SB-0404, SB-0407: one list: its `blocked` first, its level, then the certificate."""
    if _blocks(listing, check_in.issuer):
        return Verdict(listing, BLOCKED, False, ())
    if checked is None:
        return Verdict(listing, LEVEL, False, ())
    mode = _mode(listing)
    if mode not in (_REQUIRED, _WARN):  # SB-0403: no certificate is checked
        return Verdict(listing, None, False, ())
    judged = _certificates(trust, check_in, listing, checked)
    valid = any(one.counts for one in judged)
    if mode == _REQUIRED and not valid:
        return Verdict(listing, UNCERTIFIED, False, judged)
    return Verdict(listing, None, not valid, judged)


def verdicts(
    trust: Trust,
    check_in: CheckIn,
    listings: Sequence[Listing],
    checks: Sequence[pki.Checked | None],
    seen: Consulted,
) -> tuple[Verdict, ...]:
    """Step 6 (SB-0431): what each list naming the client says, with what the certificates' checks read."""
    found = tuple(verdict(trust, check_in, listing, checked) for listing, checked in zip(listings, checks))
    for one in found:
        for judged in one.judged:  # SB-0907: a statement is named only when a certificate was checked
            seen.compliance(judged.statement, judged.revocations, judged.signers)
    return found


def refusal(found: Sequence[Verdict]) -> Refused | None:
    """SB-0405, SB-0432: accepted when one list at least allows; else refused, as blocked only if every list blocks."""
    if any(one.allows for one in found):
        return None
    blocked = bool(found) and all(one.refused == BLOCKED for one in found)
    return Refused(6, "ois-blocked" if blocked else "ois-not-authorized", signed=True)


def allowed_by(found: Sequence[Verdict]) -> list[dict[str, object]]:
    """SB-0405: the lists that allow the check-in, each the list that names the client, by issuer and `seq`."""
    copies = [one.listing.source for one in found if one.allows]
    return [{"issuer": copy.issuer, "list": copy.kind, "seq": copy.seq} for copy in copies]


def marked(found: Sequence[Verdict]) -> list[str]:
    """SB-0402: the authorities whose credentials alone cover data that is marked: every list of theirs that
    allows the OIS does so under `warn`, with no valid compliance certificate."""
    allowing = [one for one in found if one.allows]
    authorities = dict.fromkeys(one.listing.authority for one in allowing)
    return [
        authority
        for authority in authorities
        if all(one.marked for one in allowing if one.listing.authority == authority)
    ]
