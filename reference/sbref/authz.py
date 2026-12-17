"""Section 3 and gate 7: each authorization of a request judged in the order of SB-0340, and the chains they form."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType

from . import geo, jose, params, payloads, pki, schemas, trust as lists_held, versions

TYP = "sb-authorization+jwt"
PURPOSE = "state-bridge"

_SCHEMA = "messages/authorization.json"
_UUID = "common/uuid.json"
_NO_DETAIL: Mapping[str, object] = MappingProxyType({})


@dataclass(frozen=True)
class Grant:
    """What one link allows (SB-0352)."""

    regions: tuple[str, ...]
    polygons: tuple[payloads.Polygon, ...]
    scopes: frozenset[str]
    vertical: payloads.VerticalLimits | None
    operators: frozenset[str] | None
    exp: int


@dataclass(frozen=True)
class Link:
    """One authorization of a request, judged."""

    index: int  # its position in the request
    raw: str
    jti: str | None  # None when it cannot be read
    claims: Mapping[str, object] | None
    reason: str | None  # the sub-reason of the first check it fails (SB-0340, SB-0650); None in a valid chain
    detail: Mapping[str, object]  # what the rejection carries besides the reason (SB-0342)
    signer: pki.Checked | None


@dataclass(frozen=True)
class Chain:
    """A valid chain: one or two links ending at the request's issuer (SB-0651), which its state lists (SB-0354)."""

    credential: Link
    delegation: Link | None
    authority: str
    state: str
    listing: lists_held.Listing  # the listing that passes SB-0354
    grants: tuple[Grant, ...]  # what each link allows, the credential first

    @property
    def links(self) -> tuple[Link, ...]:
        """The links in chain order."""
        return (self.credential,) if self.delegation is None else (self.credential, self.delegation)

    @property
    def scopes(self) -> frozenset[str]:
        """SB-0352: the scopes every link grants."""
        return frozenset.intersection(*(grant.scopes for grant in self.grants))


@dataclass(frozen=True)
class Rebuilt:
    """A chain a data client rebuilds from the authorizations it carried in a request (SB-5609, SB-0743): read
    again from its own copies, and not verified again, since the OIS did that and says which it accepted."""

    credential: Link
    delegation: Link | None
    grants: tuple[Grant, ...]  # what each link allows, the credential first

    @property
    def jtis(self) -> tuple[str, ...]:
        """The chain's authorizations by `jti`, in chain order, as an answer names a chain (SB-0666)."""
        links = (self.credential,) if self.delegation is None else (self.credential, self.delegation)
        return tuple(link.jti for link in links)  # type: ignore[misc]

    @property
    def root(self) -> str:
        """SB-0743: the `jti` of the chain's root credential."""
        return self.credential.jti  # type: ignore[return-value]

    @property
    def authority(self) -> str:
        """The state authority that issued the chain's credential."""
        return self.credential.claims["iss"]  # type: ignore[index, return-value]

    @property
    def entity(self) -> str:
        """The state entity the chain's credential was issued to."""
        return self.credential.claims["sub"]  # type: ignore[index, return-value]


@dataclass(frozen=True)
class Relied:
    """SB-0682, SB-5619: the copies the check rested on."""

    authority_statements: tuple[lists_held.Copy, ...]
    client_lists: tuple[lists_held.Copy, ...]
    revocation_lists: tuple[lists_held.Copy, ...]
    crls: tuple[pki.CrlUsed, ...]


@dataclass(frozen=True)
class Verified:
    """SB-1025: an authorization whose signature and signer's certificate validated, by its SHA-256 and its expiry."""

    digest: str
    exp: int


@dataclass(frozen=True)
class Evaluation:
    """Gate 7's result."""

    links: tuple[Link, ...]  # every authorization, in the request's order
    chains: tuple[Chain, ...]  # the valid chains
    relied: Relied
    verified: tuple[Verified, ...] = ()  # SB-1025: each authorization verified with success in this evaluation


@dataclass
class _Work:
    """One authorization while it is judged."""

    index: int
    raw: str
    jti: str | None = None
    signed: jose.Signed | None = None
    claims: Mapping[str, object] | None = None
    grant: Grant | None = None
    reason: str | None = None
    detail: Mapping[str, object] = _NO_DETAIL
    signer: pki.Checked | None = None
    parents: list[_Work] = field(default_factory=list)  # for a delegation: the credentials it counts under
    verified: bool = False  # its signature and its signer's certificate validated (SB-1025)
    chained: bool = False  # in a chain that ends at the request's issuer
    counted: bool = False  # in a chain that its state's listing passes

    @property
    def is_delegation(self) -> bool:
        return self.claims is not None and "parent" in self.claims

    def fail(self, reason: str, detail: Mapping[str, object] = _NO_DETAIL) -> None:
        """Give the sub-reason of the first check failed; a later one changes nothing."""
        if self.reason is None:
            self.reason, self.detail = reason, detail


class _Consulted:
    """What the check reads of the lists and CRLs, remembered for `relied_on` (SB-0682)."""

    def __init__(self, trust: lists_held.Trust) -> None:
        self.trust = trust
        self._listings: dict[str, tuple[lists_held.Listing, ...]] = {}
        self.statements: dict[str, lists_held.Copy] = {}
        self.client_lists: dict[tuple[str, str], lists_held.Copy] = {}
        self.revocation_lists: dict[str, lists_held.Copy] = {}
        self.crls: dict[tuple[str, int], pki.CrlUsed] = {}

    def signer(self, checked: pki.Checked | None) -> None:
        """Remember the CRLs a certificate check consulted."""
        for crl in checked.crls if checked is not None else ():
            self.crls[(crl.issuer, crl.number)] = crl

    def _behind(self, copy: lists_held.Copy, listed_by: str | None = None) -> None:
        """Remember the CRLs consulted to count a copy of a list."""
        self.signer(self.trust.standing(copy, listed_by).signer)

    def statement(self, authority: str) -> lists_held.Copy | None:
        """SB-5607: the statement of a credential's authority, when the OIS serves its state and it counts."""
        if authority not in self.statements:
            copy = self.trust.statement(authority)
            if copy is None:
                return None
            self.statements[authority] = copy
            self._behind(copy)
        return self.statements[authority]

    def client_list(self, authority: str) -> lists_held.Copy | None:
        """The data-client list of an authority, read to check a chain."""
        key = (authority, authority)
        if key not in self.client_lists:
            copy = self.trust.client_list(authority)
            if copy is None:
                return None
            self.client_lists[key] = copy
            self._behind(copy)
        return self.client_lists[key]

    def entity_clients(self, authority: str, entity: str) -> None:
        """SB-0354: the client list of a chain's entity that the authority's data-client list names."""
        copy = self.trust.entity_clients(authority, entity)
        if copy is not None and (authority, entity) not in self.client_lists:
            self.client_lists[(authority, entity)] = copy
            self._behind(copy, authority)

    def authority_revocations(self, authority: str) -> lists_held.Copy | None:
        """SB-0335: the revocation list of an authority, when it counts."""
        copy = self.trust.authority_revocations(authority)
        if copy is not None and authority not in self.revocation_lists:
            self.revocation_lists[authority] = copy
            self._behind(copy)
        return copy

    def entity_revocations(self, authority: str, entity: str) -> lists_held.Copy | None:
        """SB-0332, SB-0335: an entity's revocation list, when it counts under that authority's listing."""
        copy = self.trust.entity_revocations(authority, entity)
        if copy is not None and entity not in self.revocation_lists:
            self.revocation_lists[entity] = copy
            self._behind(copy, authority)
        return copy

    def listings(self, client: str) -> tuple[lists_held.Listing, ...]:
        """Every listing of a client that counts now, read once."""
        if client not in self._listings:
            self._listings[client] = self.trust.listings(client)
        return self._listings[client]

    def relied(self) -> Relied:
        """Everything consulted, each copy once."""
        clients = {(copy.issuer, copy.kind): copy for copy in self.client_lists.values()}
        return Relied(
            tuple(self.statements.values()),
            tuple(clients.values()),
            tuple(self.revocation_lists.values()),
            tuple(self.crls.values()),
        )


def _readable_jti(raw: object) -> str | None:
    """The `jti` of an authorization whose claims can be read as a JSON object, whatever else is wrong with it."""
    parts = raw.split(".") if isinstance(raw, str) else []
    try:
        claims = jose.load_json(jose.b64url_decode(parts[1])) if len(parts) == 3 else None  # SB-5102
    except (UnicodeDecodeError, ValueError):
        return None
    jti = claims.get("jti") if isinstance(claims, dict) else None
    return jti if isinstance(jti, str) and not schemas.errors(_UUID, jti) else None


def _unknown_claim(claims: Mapping[str, object]) -> str | None:
    """SB-0342: the first claim the schema does not name, at the top level, then within `airspace`."""
    for claim in claims:
        if claim not in schemas.property_names(_SCHEMA):
            return claim
    airspace = claims.get("airspace")
    for member in airspace if isinstance(airspace, dict) else ():
        if member not in schemas.property_names(_SCHEMA, "airspace"):
            return f"airspace.{member}"
    return None


def _grant_of(claims: Mapping[str, object]) -> Grant:
    """What an authorization that passed its schema allows."""
    airspace: Mapping[str, list] = claims["airspace"]  # type: ignore[assignment]
    limits, operators = claims.get("vertical"), claims.get("operators")
    return Grant(
        regions=tuple(payloads.region_code(region) for region in airspace.get("regions", ())),
        polygons=tuple(payloads.polygon(drawn) for drawn in airspace.get("polygons", ())),
        scopes=frozenset(claims["scopes"]),  # type: ignore[arg-type]
        vertical=payloads.vertical_limits(limits) if limits is not None else None,
        operators=frozenset(operators) if operators is not None else None,  # type: ignore[arg-type]
        exp=claims["exp"],  # type: ignore[arg-type]
    )


def _read(index: int, raw: str) -> _Work:
    """The checks of form: SB-0341, SB-0345, SB-0342, SB-0343, then the rest of the schema (decision 0055)."""
    work = _Work(index, raw, jti=_readable_jti(raw))
    try:
        signed = jose.parse(raw)
    except jose.Malformed:
        work.fail("malformed")
        return work
    work.signed, work.claims = signed, MappingProxyType(signed.claims)
    if signed.header.get("typ") != TYP or not jose.alg_allowed(signed):
        work.fail("malformed")
    elif not versions.well_formed(signed.claims.get("sb_ver")):
        work.fail("malformed")
    elif (unknown := _unknown_claim(signed.claims)) is not None:
        work.fail("unknown-claim", {"claim": unknown, "sb_ver": signed.claims["sb_ver"]})
    elif signed.claims.get("purpose") != PURPOSE:
        work.fail("wrong-purpose")
    elif schemas.errors(_SCHEMA, signed.claims):
        work.fail("malformed")
    elif _not_a_polygon(signed.claims):
        work.fail("malformed")  # SB-0341: among the rest of its claims, after the unknown claims and the purpose
    else:
        work.grant = _grant_of(signed.claims)
    return work


def _not_a_polygon(claims: Mapping[str, object]) -> bool:
    """SB-0341, SB-0662: the claims, which passed their schema, hold a polygon with crossing edges, a repeated vertex
    or a last vertex equal to its first."""
    airspace: Mapping[str, list] = claims["airspace"]  # type: ignore[assignment]
    for drawn in airspace.get("polygons", ()):
        shape = payloads.polygon(drawn)
        if geo.edges_cross(shape) or geo.repeated_vertex(shape):
            return True
    return False


def _signer_reason(work: _Work, checked: pki.Checked, first_verified: Mapping[str, int]) -> str | None:
    """SB-0253, SB-0137, SB-1022: the sub-reason of a signer that fails the certificate check, or None."""
    failures = set(checked.failures)
    held_since = first_verified.get(jose.sha256_b64url(work.raw.encode("utf-8")))
    if checked.revocations and all(pki.kept_despite_revocation(entry, held_since) for entry in checked.revocations):
        failures.discard("revoked")  # SB-0265, SB-1022, SB-1023: each revoked certificate on the path, by its entry
    if "revoked" in failures:
        return "revoked"
    if "crl-stale" in failures:
        return "crl-stale"
    if failures or not jose.thumbprint_ok(work.signed):  # type: ignore[arg-type]
        return "signature-invalid"
    return None


def _signer_demands(work: _Work, trust: lists_held.Trust) -> pki.Demands | None:
    """SB-0255, SB-0247 for a credential; SB-0257 for a delegation, whose CA test waits for its parent (SB-0355)."""
    issuer: str = work.claims["iss"]  # type: ignore[index, assignment]
    if not work.is_delegation:
        return trust.authority_demands(issuer)
    return pki.Demands(issuer=issuer, anchors=pki.anchors_for_participant(trust.holdings, issuer))


def _judge_signature(work: _Work, seen: _Consulted, first_verified: Mapping[str, int], now: int) -> None:
    """SB-5607, SB-0253, SB-0344: the issuer, its certificate, then the signature."""
    issuer: str = work.claims["iss"]  # type: ignore[index, assignment]
    if not work.is_delegation and seen.statement(issuer) is None:
        return work.fail("issuer-not-trusted")
    demands = _signer_demands(work, seen.trust)
    if demands is None:
        return work.fail("issuer-not-trusted")
    signed: jose.Signed = work.signed  # type: ignore[assignment]
    work.signer = pki.check(signed.x5c, demands, seen.trust.crls, seen.trust.holdings.profile, now)
    seen.signer(work.signer)
    reason = _signer_reason(work, work.signer, first_verified)
    if reason is not None:
        return work.fail(reason)
    if not jose.signature_ok(signed):
        return work.fail("signature-invalid")
    work.verified = True
    return None


def _judge_dates_and_limits(work: _Work, seen: _Consulted, asked: str | None, now: int) -> None:
    """SB-0346, SB-0347, SB-0668, SB-0665: the dates, the signer's validity, the map version the chain is read in,
    the limits."""
    claims: Mapping[str, int] = work.claims  # type: ignore[assignment]
    signer: pki.Checked = work.signer  # type: ignore[assignment]
    grant: Grant = work.grant  # type: ignore[assignment]
    if now < claims["nbf"] - params.CLOCK_WINDOW_S:
        work.fail("not-yet-valid")
    elif now > claims["exp"] + params.CLOCK_WINDOW_S:
        work.fail("expired")
    elif signer.not_before is None or signer.not_after is None:
        work.fail("outlives-signer")
    elif claims["nbf"] < signer.not_before or claims["exp"] > signer.not_after:
        work.fail("outlives-signer")
    elif not work.is_delegation and seen.trust.chain_map(claims["iss"], asked) is None:  # type: ignore[arg-type]
        work.fail("boundary-map-unknown")
    elif grant.vertical is not None and not grant.vertical.barometric:
        work.fail("limit-not-evaluable")


def _withdrawn(claims: Mapping[str, object], revocations: lists_held.Copy) -> bool:
    """SB-0334: the authorization's `jti` or its series is on the revocation list."""
    jtis, series = revocations.claims.get("jtis"), revocations.claims.get("series")
    return claims["jti"] in (jtis or ()) or claims["series"] in (series or ())  # type: ignore[operator]


def _judge_credential_withdrawal(work: _Work, seen: _Consulted) -> None:
    """SB-0335, SB-0334: a credential counts only under an unexpired revocation list that does not name it."""
    revocations = seen.authority_revocations(work.claims["iss"])  # type: ignore[index, arg-type]
    if revocations is None:
        work.fail("no-revocation-list")
    elif _withdrawn(work.claims, revocations):  # type: ignore[arg-type]
        work.fail("revoked")


def _derives(delegation: _Work, credential: _Work) -> bool:
    """SB-0348: the delegation's issuer is the credential's subject and its parent the credential's series."""
    mine, theirs = delegation.claims, credential.claims
    return mine["iss"] == theirs["sub"] and mine["parent"] == theirs["series"]  # type: ignore[index]


def _judge_delegation(work: _Work, credentials: Sequence[_Work], seen: _Consulted) -> None:
    """SB-0349, SB-0350, SB-0332, SB-0355, SB-0335, SB-0334: the parents a delegation counts under, step by step."""
    entity: str = work.claims["iss"]  # type: ignore[index, assignment]
    path = work.signer.path if work.signer is not None else ()

    def authority(parent: _Work) -> str:
        return parent.claims["iss"]  # type: ignore[index, return-value]

    def named(parent: _Work) -> bool:
        listed = seen.client_list(authority(parent)) is not None
        return listed and seen.trust.entity_entry(authority(parent), entity) is not None

    def kept(parent: _Work) -> bool:
        return not _withdrawn(work.claims, seen.entity_revocations(authority(parent), entity))  # type: ignore[arg-type]

    steps = (
        ("no-valid-parent", lambda parent: parent.reason is None and _derives(work, parent)),
        ("not-delegable", lambda parent: parent.claims["delegable"] is True),
        ("no-revocation-list", named),
        ("signature-invalid", lambda parent: pki.runs_through(path, seen.trust.entity_cas(authority(parent), entity))),
        ("no-revocation-list", lambda parent: seen.entity_revocations(authority(parent), entity) is not None),
        ("revoked", kept),
    )
    parents = [credential for credential in credentials if not credential.is_delegation]
    for reason, passes in steps:
        parents = [parent for parent in parents if passes(parent)]
        if not parents:
            return work.fail(reason)
    work.parents = parents
    return None


def _candidate_chains(works: Sequence[_Work], issuer: str) -> list[tuple[_Work, _Work | None]]:
    """SB-0651: the chains of one or two links whose last link's subject is the request's issuer."""
    found: list[tuple[_Work, _Work | None]] = []
    for work in works:
        if work.reason is not None or work.is_delegation:
            continue
        if work.claims["sub"] == issuer:  # type: ignore[index]
            found.append((work, None))
        for other in works:
            if other.reason is None and work in other.parents and other.claims["sub"] == issuer:  # type: ignore[index]
                found.append((work, other))
    return found


def _passing(
    listings: Sequence[lists_held.Listing],
    authority: str,
    entity: str,
    issuer_x5c: tuple[bytes, ...],
    trust: lists_held.Trust,
) -> lists_held.Listing | None:
    """SB-0354: of the listings of a request's issuer, the first by the credential's state, on its authority's
    data-client list or on its entity's client list, that the issuer's certificate passes."""
    for listing in listings:
        if listing.authority != authority or listing.entity not in (None, entity):
            continue
        if trust.check_client(listing, issuer_x5c).ok:
            return listing
    return None


def _listing_for(
    credential: _Work, issuer: str, issuer_x5c: tuple[bytes, ...], seen: _Consulted
) -> lists_held.Listing | None:
    """SB-0354: the listing of the issuer by the credential's state that the issuer's certificate passes."""
    authority: str = credential.claims["iss"]  # type: ignore[index, assignment]
    entity: str = credential.claims["sub"]  # type: ignore[index, assignment]
    seen.client_list(authority)
    seen.entity_clients(authority, entity)
    return _passing(seen.listings(issuer), authority, entity, issuer_x5c, seen.trust)


def _link(work: _Work) -> Link:
    """An authorization, judged."""
    return Link(work.index, work.raw, work.jti, work.claims, work.reason, work.detail, work.signer)


def _chains(works: Sequence[_Work], issuer: str, issuer_x5c: tuple[bytes, ...], seen: _Consulted) -> list[Chain]:
    """SB-0351, SB-0354: the chains that count, and the sub-reason of each authorization in none."""
    counted: list[tuple[_Work, _Work | None, lists_held.Listing]] = []
    for credential, delegation in _candidate_chains(works, issuer):
        members = [credential] if delegation is None else [credential, delegation]
        for member in members:
            member.chained = True
        listing = _listing_for(credential, issuer, issuer_x5c, seen)
        if listing is not None:
            counted.append((credential, delegation, listing))
            for member in members:
                member.counted = True
    for work in works:
        if work.reason is None and not work.counted:
            work.fail("client-not-listed" if work.chained else "wrong-subject")
    found = []
    for credential, delegation, listing in counted:
        grants = tuple(member.grant for member in (credential, delegation) if member is not None)
        found.append(
            Chain(
                _link(credential), None if delegation is None else _link(delegation),
                listing.authority, listing.state, listing, grants,  # type: ignore[arg-type]
            )
        )  # fmt: skip
    return found


def evaluate(
    authorizations: Sequence[str],
    issuer: str,
    issuer_x5c: Sequence[bytes],
    trust: lists_held.Trust,
    first_verified: Mapping[str, int],
    now: int,
    asked: str | None = None,
) -> Evaluation:
    """SB-0340, SB-0650 to SB-0652, SB-0668: judge each authorization of a request, and find the valid chains;
    `asked` is the boundary-map version the request names, if any."""
    seen = _Consulted(trust.at(now))
    works = [_read(index, raw) for index, raw in enumerate(authorizations)]
    for work in works:
        if work.reason is None:
            _judge_signature(work, seen, first_verified, now)
        if work.reason is None:
            _judge_dates_and_limits(work, seen, asked, now)
        if work.reason is None and not work.is_delegation:
            _judge_credential_withdrawal(work, seen)
    for work in works:
        if work.reason is None and work.is_delegation:
            _judge_delegation(work, works, seen)
    chains = _chains(works, issuer, tuple(issuer_x5c), seen)
    verified = tuple(
        Verified(jose.sha256_b64url(work.raw.encode("utf-8")), work.claims["exp"])  # type: ignore[index]
        for work in works
        if work.verified
    )
    return Evaluation(tuple(_link(work) for work in works), tuple(chains), seen.relied(), verified)


def rebuild(authorizations: Sequence[str], issuer: str) -> tuple[Rebuilt, ...]:
    """SB-5609, SB-0743, SB-0651: every chain of one or two links, ending at the request's issuer, that the
    authorizations the issuer carried form; one that cannot be read as an authorization is in none."""
    works = [work for work in (_read(index, raw) for index, raw in enumerate(authorizations)) if work.reason is None]
    found = []
    for work in works:
        if work.is_delegation:
            continue
        if work.claims["sub"] == issuer:  # type: ignore[index]
            found.append(Rebuilt(_link(work), None, (work.grant,)))  # type: ignore[arg-type]
        for other in works:
            if other.is_delegation and _derives(other, work) and other.claims["sub"] == issuer:  # type: ignore[index]
                found.append(Rebuilt(_link(work), _link(other), (work.grant, other.grant)))  # type: ignore[arg-type]
    return tuple(found)


def count(
    rebuilt: Rebuilt, issuer: str, issuer_x5c: Sequence[bytes], trust: lists_held.Trust
) -> Chain | None:
    """SB-5611, SB-0354: a rebuilt chain as one that counts, when its credential's state lists the issuer and the
    issuer's certificate passes that listing; None for a chain that counts for nothing."""
    listings = trust.listings(issuer)
    listing = _passing(listings, rebuilt.authority, rebuilt.entity, tuple(issuer_x5c), trust)
    if listing is None:
        return None
    return Chain(rebuilt.credential, rebuilt.delegation, listing.authority, listing.state, listing, rebuilt.grants)


def reads_as_delegation(raw: object) -> bool:
    """Whether an authorization, unverified, reads as a delegation: claims that carry `parent` (SB-0647)."""
    parts = raw.split(".") if isinstance(raw, str) else []
    try:
        claims = jose.load_json(jose.b64url_decode(parts[1])) if len(parts) == 3 else None  # SB-5102
    except (UnicodeDecodeError, ValueError):
        return False
    return isinstance(claims, dict) and "parent" in claims
