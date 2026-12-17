"""What a decision rested on, as an answer or a signed error names it in `relied_on` (SB-0682, SB-0907)."""

from __future__ import annotations

from collections.abc import Sequence

from . import authz, pki
from .trust import Copy, Listing


class Consulted:
    """SB-0682, SB-0907, SB-5619: the copies of the lists and the CRLs a decision rested on."""

    def __init__(self) -> None:
        self._statements: dict[str, Copy] = {}
        self._client_lists: dict[tuple[str, str], Copy] = {}
        self._revocation_lists: dict[str, Copy] = {}
        self._crls: dict[tuple[str, int], pki.CrlUsed] = {}
        self._verified: dict[str, authz.Verified] = {}

    def _signers(self, checks: Sequence[pki.Checked]) -> None:
        for checked in checks:
            for crl in checked.crls:
                self._crls[(crl.issuer, crl.number)] = crl

    def listings(self, listings: Sequence[Listing]) -> None:
        """Gate 3: each list that names the issuer, the list that files an entity's, and the CRLs behind them."""
        for listing in listings:
            for copy in (listing.source, listing.via):
                if copy is not None:
                    self._client_lists[(copy.issuer, copy.kind)] = copy
            self._signers(listing.signers)

    def certificate(self, checks: Sequence[pki.Checked]) -> None:
        """Gate 4: the CRLs consulted for the sender's certificate."""
        self._signers(checks)

    def chains(self, relied: authz.Relied) -> None:
        """Gate 7: what the check of the authorizations and of the chains consulted."""
        for copy in relied.authority_statements:
            self._statements[copy.issuer] = copy
        for copy in relied.client_lists:
            self._client_lists[(copy.issuer, copy.kind)] = copy
        for copy in relied.revocation_lists:
            self._revocation_lists[copy.issuer] = copy
        for crl in relied.crls:
            self._crls[(crl.issuer, crl.number)] = crl

    def verifications(self, found: Sequence[authz.Verified]) -> None:
        """SB-1025: the authorizations verified with success while the request was judged."""
        for verified in found:
            self._verified.setdefault(verified.digest, verified)

    def verified(self) -> tuple[authz.Verified, ...]:
        """SB-1025: every authorization verified with success, each once."""
        return tuple(self._verified.values())

    def compliance(
        self, statement: Copy | None, revocations: Copy | None, signers: Sequence[pki.Checked]
    ) -> None:
        """SB-0907: what the check of a compliance certificate read: the statement, the tester's list, their CRLs."""
        if statement is not None:
            self._statements[statement.issuer] = statement
        if revocations is not None:
            self._revocation_lists[revocations.issuer] = revocations
        self._signers(signers)

    def relied_on(self) -> dict[str, list[dict[str, object]]]:
        """The `relied_on` of an answer or of a signed error: lists by issuer and `seq`, CRLs by issuer and number."""

        def named(copies) -> list[dict[str, object]]:  # noqa: ANN001 - copies of lists
            return [{"issuer": copy.issuer, "seq": copy.seq} for copy in copies]

        return {
            "authority_statements": named(self._statements.values()),
            "client_lists": named(self._client_lists.values()),
            "revocation_lists": named(self._revocation_lists.values()),
            "crls": [{"issuer": crl.issuer, "number": crl.number} for crl in self._crls.values()],
        }
