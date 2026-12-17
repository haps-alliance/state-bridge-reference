"""What a receiver holds of the published lists and of the boundary map, and how it takes a new copy (section 5)."""

from __future__ import annotations

import copy
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from types import MappingProxyType

from . import jose, params, payloads, pki, schemas, versions
from .maps import BoundaryMap, read_map
from .state import HeldFile, Holdings, StateUnit

LIST_KINDS = ("authority-statement", "data-clients", "entity-clients", "revocations")
LIST_TYP = "sb-list+jwt"

_LIST_SCHEMA = "lists/list.json"
_STATEMENT, _CLIENTS, _ENTITY_CLIENTS, _REVOCATIONS = LIST_KINDS
_ENTITY, _TESTER = "entity", "tester"
_ADDRESS = re.compile(r"https://(?P<host>[A-Za-z0-9.-]+)(?::(?P<port>[0-9]{1,5}))?(?:[/?#]\S*)?")
_LABEL = re.compile(r"[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?")
_NUMBER = re.compile(r"[0-9]+|0[xX][0-9A-Fa-f]*")
_HTTPS_PORT = 443


@dataclass(frozen=True)
class Copy:
    """One copy of a list, as held."""

    raw: str
    issuer: str
    kind: str
    seq: int
    claims: Mapping[str, object]
    exp: int | None
    fetched_at: int | None


@dataclass(frozen=True)
class Standing:
    """Whether a copy counts now, read in one listing's terms."""

    counts: bool
    reason: str | None  # "expired", "signer-expired", "signer-revoked", "crl-stale" or "signer"
    signer: pki.Checked | None


@dataclass(frozen=True)
class Offered:
    """What became of a new copy."""

    outcome: str  # "used" | "kept" | "absent"
    reason: str | None
    held: Copy | None
    alert: Mapping[str, object] | None


@dataclass(frozen=True)
class MapOffered:
    """What became of a boundary-map file."""

    outcome: str  # "used" | "absent"
    reason: str | None  # "address" | "hash" | "schema"
    held: BoundaryMap | None
    alert: Mapping[str, object] | None = None  # for the receiver's own team: `not-a-boundary-map` (SB-0526) or
    # `shape-invalid` with the regions concerned (SB-5506)


@dataclass(frozen=True)
class Listing:
    """One list entry naming a data client, read in its listing state's terms (decisions 0042, 0043)."""

    client: str
    authority: str
    state: str
    entity: str | None
    source: Copy
    via: Copy | None
    entry: Mapping[str, object]
    regions: tuple[str, ...]
    cas: tuple[str, ...]
    min_level: str | None
    ois_policy: Mapping[str, object] | None
    signers: tuple[pki.Checked, ...]


def address_ok(address: object) -> bool:
    """SB-0520, SB-0546: an https address on port 443 naming its host by name, judged on its written form alone."""
    match = _ADDRESS.fullmatch(address) if isinstance(address, str) else None
    if match is None:
        return False
    labels = match["host"].split(".")
    if not all(_LABEL.fullmatch(label) for label in labels) or _NUMBER.fullmatch(labels[-1]):
        return False  # an empty label, or a host written as a number: an address, not a name
    return match["port"] is None or int(match["port"]) == _HTTPS_PORT


def _major(version: object) -> int | None:
    """The core major of an sb_ver that passes its schema; None for anything else."""
    return versions.core_major(version)


def _entry_of(entries: object, participant: str) -> Mapping[str, object] | None:
    """The first entry of a list's array whose id is the participant's."""
    for entry in entries if isinstance(entries, list) else []:
        if isinstance(entry, dict) and entry.get("id") == participant:
            return entry
    return None


def _names(value: object) -> tuple[str, ...]:
    """A list of CA names as a tuple; empty when the value is not one."""
    return tuple(value) if isinstance(value, list) else ()


class Trust:
    """What a receiver holds of the lists and the boundary map, and what counts of it at `holdings.now`."""

    def __init__(
        self, holdings: Holdings, held_copies: Iterable[HeldFile] = (), configured: Mapping[str, str] | None = None
    ) -> None:
        self._holdings = holdings
        self.crls = pki.CrlStore(holdings.crls)
        self._majors = {m for m in (_major(v) for v in holdings.supported_versions) if m is not None}
        self._configured = {v: jose.sha256_b64url(raw) for v, raw in holdings.boundary_maps.items()}  # SB-0536
        self._configured.update(configured or {})  # a version configured by its hash alone, its file not yet held
        self._files: dict[str, BoundaryMap] = {}
        for version, raw in holdings.boundary_maps.items():
            try:
                self._files[version] = read_map(raw)
            except ValueError:
                continue
        self._copies: dict[tuple[str, str], Copy] = {}
        self._judged: dict[tuple[str, str | None, str | None], Standing] | None = None  # only a view remembers
        statements = [HeldFile(text) for unit in holdings.states for text in unit.statements]
        for file in (*statements, *holdings.lists, *held_copies):
            signed, _reason = self._read(file.raw)
            if signed is not None:
                self._keep(self._copy_of(signed, file.fetched_at))

    # A view of what is held

    @property
    def holdings(self) -> Holdings:
        """What the receiver configured and holds, with the time it is judged at."""
        return self._holdings

    def at(self, now: int) -> Trust:
        """SB-5619: the copies held at this moment, judged at that time; a copy taken later does not reach it."""
        view = copy.copy(self)
        view._holdings = replace(self._holdings, now=now)
        view._copies = dict(self._copies)
        view._files = dict(self._files)
        view._judged = {}
        return view

    def set_time(self, now: int) -> None:
        """The time at which a new copy is judged and stamped, moved on by the caller's clock before each offer
        (`offer` and `offer_map` judge at the time the receiver holds; a view made by `at` does not keep an offer)."""
        self._holdings = replace(self._holdings, now=now)

    def authorities(self) -> tuple[tuple[str, str], ...]:
        """SB-0205: each authority configured, with the code of its state."""
        return tuple((unit.code, authority) for unit in self._holdings.states for authority in unit.authorities)

    # Reading a signed list

    def _read(self, body: object) -> tuple[jose.Signed | None, str | None]:
        """SB-0535, SB-0527: a list as a signed object, or why it cannot be used: form, version, then schema."""
        try:
            signed = jose.parse(body)  # type: ignore[arg-type]
        except jose.Malformed:
            return None, "form"
        if signed.header.get("typ") != LIST_TYP:
            return None, "form"
        major = _major(signed.claims.get("sb_ver"))
        if major is not None and major not in self._majors:
            return None, "version"
        if schemas.errors(_LIST_SCHEMA, signed.claims):
            return None, "schema"
        return signed, None

    @staticmethod
    def _copy_of(signed: jose.Signed, fetched_at: int | None) -> Copy:
        """A list that passed its schema, as a copy."""
        claims = signed.claims
        return Copy(
            signed.raw, claims["iss"], claims["list"], claims["seq"], MappingProxyType(claims), claims.get("exp"),
            fetched_at,
        )  # fmt: skip

    def _keep(self, copy: Copy) -> None:
        """SB-0525: one copy per issuer and kind, the highest seq; of one same copy, the one with a fetch time."""
        held = self._copies.get((copy.issuer, copy.kind))
        same = held is not None and held.raw == copy.raw and held.fetched_at is None and copy.fetched_at is not None
        if held is None or copy.seq > held.seq or same:
            self._copies[(copy.issuer, copy.kind)] = copy

    # Whom a list is signed by

    def state_of(self, authority: str) -> StateUnit | None:
        """SB-0255: the state whose configuration names that authority."""
        return pki.state_of_authority(self._holdings, authority)

    def signer_demands(self, issuer: str, kind: str, listed_by: str | None = None) -> pki.Demands | None:
        """SB-0521 to SB-0524: whom a copy must be signed by; None when nothing the receiver holds says."""
        return self._demands(issuer, kind, listed_by, None)

    def _demands(self, issuer: str, kind: str, listed_by: str | None, role: str | None) -> pki.Demands | None:
        """The signer of a list, read under the authority that files it, as an entity's or as a tester's."""
        if kind in (_STATEMENT, _CLIENTS):
            return self._authority_demands(issuer)
        if kind == _REVOCATIONS and role is None and listed_by in (None, issuer):
            return self._authority_demands(issuer)
        if listed_by is None:
            return None
        if role in (None, _ENTITY):
            found = self._entity_demands(issuer, kind, listed_by)
            if found is not None:
                return found
        if role in (None, _TESTER) and kind == _REVOCATIONS:
            return self._tester_demands(issuer, listed_by)
        return None

    def authority_demands(self, authority: str) -> pki.Demands | None:
        """SB-0255, SB-0247: whom anything an authority signs must be signed by, a credential included."""
        return self._authority_demands(authority)

    def _authority_demands(self, authority: str) -> pki.Demands | None:
        """SB-0521, SB-0522, SB-0255, SB-0247: the authority configured for a state, under its anchors and CAs."""
        unit = self.state_of(authority)
        if unit is None:
            return None
        return pki.Demands(issuer=authority, anchors=unit.anchors, cas=unit.cas)

    def _entity_demands(self, entity: str, kind: str, listed_by: str) -> pki.Demands | None:
        """SB-0523, SB-0257, SB-0247: an entity, under its ID's anchors and the CAs the listing names for it."""
        via = self.client_list(listed_by)
        entry = _entry_of(via.claims.get("entities"), entity) if via is not None else None
        if via is None or entry is None:
            return None
        if kind == _ENTITY_CLIENTS and "client_list" not in entry:
            return None  # SB-0516, decision 0043: this state names no client list for the entity
        cas = _names(entry.get("ca")) or _names(via.claims.get("ca"))
        return pki.Demands(issuer=entity, anchors=pki.anchors_for_participant(self._holdings, entity), cas=cas)

    def tester_demands(self, authority: str, tester: str) -> pki.Demands | None:
        """SB-0421, SB-0524: whom anything a tester signs must be signed by, a compliance certificate included."""
        return self._tester_demands(tester, authority)

    def _tester_demands(self, tester: str, listed_by: str) -> pki.Demands | None:
        """SB-0524, SB-0257, SB-0247: a tester, under its ID's anchors and the CAs its entry names."""
        entry = self.tester_entry(listed_by, tester)
        if entry is None:
            return None
        anchors = pki.anchors_for_participant(self._holdings, tester)
        return pki.Demands(issuer=tester, anchors=anchors, cas=_names(entry.get("ca")))

    # Whether a copy counts now

    def _expired(self, copy: Copy) -> bool:
        """SB-0531, SB-0153: past its own expiry, with the leeway of P-01."""
        return copy.exp is not None and self._holdings.now > copy.exp + params.CLOCK_WINDOW_S

    def _signer_reason(
        self, signed: jose.Signed, checked: pki.Checked, fetched_at: int | None, held: bool
    ) -> str | None:
        """Why a signer fails, the first of `signer-revoked`, `crl-stale`, `signer-expired` and `signer` when it fails
        in several ways (README of the vectors, as SB-0253 reads an authorization's signer); a copy held is read by
        SB-0532, SB-0533 and SB-0263, a new one by SB-0254."""
        failures = set(checked.failures)
        every_kept = bool(checked.revocations) and all(
            pki.kept_despite_revocation(entry, fetched_at) for entry in checked.revocations
        )
        if held and every_kept:  # SB-0533, SB-0265, SB-1022, SB-1023: each revoked certificate on the path, by its entry
            failures.discard("revoked")
        if "revoked" in failures:
            return "signer-revoked"
        if "crl-stale" in failures:
            return "crl-stale"  # SB-0263, SB-0266
        last = checked.not_after
        if "dates" in failures and not failures - {"dates"}:  # SB-0532: the signer's own certificate has run out
            expired = last is not None and self._holdings.now > last + params.CLOCK_WINDOW_S
            return "signer-expired" if expired else "signer"
        if failures or not jose.alg_allowed(signed) or not jose.thumbprint_ok(signed):  # SB-0133, SB-0137
            return "signer"
        return None if jose.signature_ok(signed) else "signer"

    def standing(self, copy: Copy, listed_by: str | None = None) -> Standing:
        """SB-0531 to SB-0533, SB-0263: whether a copy held counts now, in the terms of the listing given."""
        return self._standing(copy, listed_by, None)

    def _standing(self, copy: Copy, listed_by: str | None, role: str | None) -> Standing:
        """The standing of a copy held, read as the list of an entity or of a tester when a role is given."""
        key = (copy.raw, listed_by, role)
        if self._judged is not None and key in self._judged:
            return self._judged[key]
        found = self._judge_held(copy, listed_by, role)
        if self._judged is not None:
            self._judged[key] = found
        return found

    def _judge_held(self, copy: Copy, listed_by: str | None, role: str | None) -> Standing:
        """SB-0531 to SB-0533, SB-0263: a copy held, judged now."""
        if self._expired(copy):
            return Standing(False, "expired", None)
        demands = self._demands(copy.issuer, copy.kind, listed_by, role)
        if demands is None:
            return Standing(False, "signer", None)
        signed = jose.parse(copy.raw)
        checked = pki.check(signed.x5c, demands, self.crls, self._holdings.profile, self._holdings.now)
        reason = self._signer_reason(signed, checked, copy.fetched_at, held=True)
        return Standing(reason is None, reason, checked)

    def _counting(
        self, issuer: str, kind: str, listed_by: str | None = None, role: str | None = None
    ) -> tuple[Copy, Standing] | None:
        """The copy held of an issuer and kind with its standing, when it counts now."""
        copy = self._copies.get((issuer, kind))
        if copy is None:
            return None
        standing = self._standing(copy, listed_by, role)
        return (copy, standing) if standing.counts else None

    def _counted(self, issuer: str, kind: str, listed_by: str | None = None, role: str | None = None) -> Copy | None:
        """The copy held of an issuer and kind, when it counts now."""
        found = self._counting(issuer, kind, listed_by, role)
        return found[0] if found is not None else None

    # The read side

    def held(self, issuer: str, kind: str) -> Copy | None:
        """SB-0525: the one copy held of an issuer and kind, whether or not it counts."""
        return self._copies.get((issuer, kind))

    def statement(self, authority: str) -> Copy | None:
        """SB-0521: the statement of a configured authority, when it counts now."""
        return self._counted(authority, _STATEMENT)

    def _counting_clients(self, authority: str) -> tuple[Copy, Standing] | None:
        """SB-0522: the data-client list of a configured authority with its standing, when it and the authority's
        statement count now; without the statement, as if the list had never been fetched."""
        return self._counting(authority, _CLIENTS) if self.statement(authority) is not None else None

    def client_list(self, authority: str) -> Copy | None:
        """SB-0522: the data-client list of a configured authority, when it and the authority's statement count now."""
        found = self._counting_clients(authority)
        return found[0] if found is not None else None

    def authority_revocations(self, authority: str) -> Copy | None:
        """SB-0522: the revocation list of a configured authority, when it and the authority's statement count now."""
        return self._counted(authority, _REVOCATIONS) if self.statement(authority) is not None else None

    def entity_entry(self, authority: str, entity: str) -> Mapping[str, object] | None:
        """The entity's entry in the entities of that authority's data-client list."""
        via = self.client_list(authority)
        return _entry_of(via.claims.get("entities"), entity) if via is not None else None

    def entity_revocations(self, authority: str, entity: str) -> Copy | None:
        """SB-0523: an entity's revocation list, when it counts under that authority's listing."""
        return self._counted(entity, _REVOCATIONS, authority, _ENTITY)

    def entity_clients(self, authority: str, entity: str) -> Copy | None:
        """SB-0516, SB-0523: an entity's client list, when it counts under that authority's listing."""
        return self._counted(entity, _ENTITY_CLIENTS, authority, _ENTITY)

    def tester_entry(self, authority: str, tester: str) -> Mapping[str, object] | None:
        """The tester's entry in the testers of that authority's statement."""
        statement = self.statement(authority)
        return _entry_of(statement.claims.get("testers"), tester) if statement is not None else None

    def tester_revocations(self, authority: str, tester: str) -> Copy | None:
        """SB-0524: a tester's revocation list, when it counts under that authority's statement."""
        return self._counted(tester, _REVOCATIONS, authority, _TESTER)

    def _pinned(self, pin: Mapping[str, object]) -> BoundaryMap | None:
        """SB-0526, SB-0536: the file held for a statement's pin, when the pin is at the hash configured."""
        version, digest = pin.get("version"), pin.get("sha256")
        if not isinstance(version, str) or self._configured.get(version) != digest:
            return None
        file = self._files.get(version)
        return file if file is not None and file.sha256 == digest else None

    def chain_map(self, authority: str, asked: str | None) -> BoundaryMap | None:
        """SB-0667, SB-0668: the one file a chain's named regions are read in: the version asked when the authority's
        statement pins it at the hash configured, else the statement's current version, its first pin; None when
        that version is not pinned at a configured hash or its file is not the one configured, no older pin tried."""
        statement = self.statement(authority)
        pins = statement.claims.get("boundary_maps") if statement is not None else None
        if not isinstance(pins, list) or not pins:
            return None
        asked_pin = next((pin for pin in pins if asked is not None and pin.get("version") == asked), None)
        usable = asked_pin is not None and self._configured.get(asked) == asked_pin.get("sha256")
        return self._pinned(asked_pin if usable else pins[0])

    def pins(self, authority: str) -> tuple[str, ...]:
        """SB-0536, SB-0668: the versions the statement pins at the hash configured for each, current first."""
        statement = self.statement(authority)
        pins = statement.claims.get("boundary_maps") if statement is not None else None
        found = []
        for pin in pins if isinstance(pins, list) else []:
            version = pin.get("version")
            if isinstance(version, str) and self._configured.get(version) == pin.get("sha256"):
                found.append(version)
        return tuple(found)

    def pinned(self, version: object) -> bool:
        """SB-0636: some authority statement that counts pins this version at the hash configured for it."""
        return any(version in self.pins(authority) for _state, authority in self.authorities())

    def file(self, version: str) -> BoundaryMap | None:
        """SB-0526: the file held of a version, when it is the one configured."""
        held = self._files.get(version)
        return held if held is not None and held.sha256 == self._configured.get(version) else None

    def entity_cas(self, authority: str, entity: str) -> tuple[str, ...]:
        """SB-0247, SB-0355: the CAs the authority's data-client list names for an entity it files."""
        via = self.client_list(authority)
        entry = _entry_of(via.claims.get("entities"), entity) if via is not None else None
        if via is None or entry is None:
            return ()
        return _names(entry.get("ca")) or _names(via.claims.get("ca"))

    def policy_levels(self, authority: str) -> tuple[pki.PolicyLevel, ...]:
        """SB-0230, decision 0040: the levels the authority's statement maps its CAs' own policies to."""
        statement = self.statement(authority)
        entries = statement.claims.get("policy_levels") if statement is not None else None
        found = []
        for entry in entries if isinstance(entries, list) else []:
            found.append(pki.PolicyLevel(entry["ca"], entry["policy"], entry["level"]))
        return tuple(found)

    def client_demands(self, listing: Listing) -> pki.Demands:
        """SB-0641, SB-0354: what one listing asks of its client's certificate (SB-0245, SB-0247, SB-0257)."""
        return pki.Demands(
            issuer=listing.client,
            anchors=pki.anchors_for_participant(self._holdings, listing.client),
            cas=listing.cas,
            min_level=listing.min_level,
            policy_levels=self.policy_levels(listing.authority),
        )

    def check_client(self, listing: Listing, x5c: tuple[bytes, ...]) -> pki.Checked:
        """SB-0641, SB-0354: the certificate check of a client's certificate, in the terms of one listing."""
        holdings = self._holdings
        return pki.check(x5c, self.client_demands(listing), self.crls, holdings.profile, holdings.now)

    def _current_map(self, authority: str) -> BoundaryMap | None:
        """SB-0506, SB-0537: the file of the current version of an authority's statement, its first pin."""
        statement = self.statement(authority)
        pins = statement.claims.get("boundary_maps") if statement is not None else None
        return self._pinned(pins[0]) if isinstance(pins, list) and pins else None

    def current_map(self, authority: str) -> BoundaryMap | None:
        """SB-0540: the file of the current boundary-map version of an authority's statement, when it can be used."""
        return self._current_map(authority)

    def _regions(self, authority: str, state: str, entry: Mapping[str, object]) -> tuple[str, ...]:
        """SB-0537: the entry's regions that the current map of the listing statement assigns to that state."""
        current = self._current_map(authority)
        regions = entry.get("regions")
        if current is None or not isinstance(regions, list):
            return ()
        found = []
        for region in regions:
            try:
                code = payloads.region_code(region)
            except payloads.PayloadError:
                continue
            if current.assignment.get(code) == state:
                found.append(code)
        return tuple(found)

    def _listing(
        self, client: str, authority: str, state: str, entity: str | None, source: tuple[Copy, Standing],
        via: tuple[Copy, Standing], entry: Mapping[str, object],
    ) -> Listing:  # fmt: skip
        """One entry as a listing: SB-0537 for its regions, SB-0247 for its CAs, SB-0517 for level and policy."""
        policy = via[0].claims.get("ois_policy")
        behind = (source, via) if entity is not None else (source,)
        return Listing(
            client=client,
            authority=authority,
            state=state,
            entity=entity,
            source=source[0],
            via=via[0] if entity is not None else None,
            entry=entry,
            regions=self._regions(authority, state, entry),
            cas=_names(entry.get("ca")) or _names(source[0].claims.get("ca")),
            min_level=via[0].claims.get("min_level"),  # type: ignore[arg-type]
            ois_policy=policy if isinstance(policy, dict) else None,
            signers=tuple(standing.signer for _copy, standing in behind if standing.signer is not None),
        )

    def _listings_under(self, client: str, authority: str, state: str) -> list[Listing]:
        """The listings of a client under one authority: on its data-client list, then on its entities' lists."""
        via = self._counting_clients(authority)
        if via is None:
            return []
        found = []
        for entry in _entries(via[0], "clients", client):
            found.append(self._listing(client, authority, state, None, via, via, entry))
        entities = via[0].claims.get("entities")
        for filed in entities if isinstance(entities, list) else []:
            source = self._counting(filed["id"], _ENTITY_CLIENTS, authority, _ENTITY)
            if source is None:
                continue
            for entry in _entries(source[0], "clients", client):
                found.append(self._listing(client, authority, state, filed["id"], source, via, entry))
        return found

    def listings(self, client: str) -> tuple[Listing, ...]:
        """SB-0502, SB-0516, SB-0517, SB-0537: every entry naming the client that counts now, state by state."""
        found: list[Listing] = []
        for unit in self._holdings.states:
            for authority in unit.authorities:
                found += self._listings_under(client, authority, unit.code)
        return tuple(found)

    def clients(self) -> tuple[str, ...]:
        """SB-0540: every data client that a list which counts now names, a data-client list or an entity's."""
        found: list[str] = []
        for _state, authority in self.authorities():
            via = self.client_list(authority)
            if via is None:
                continue
            copies = [via]
            entities = via.claims.get("entities")
            for filed in entities if isinstance(entities, list) else []:
                copies.append(self._counted(filed["id"], _ENTITY_CLIENTS, authority, _ENTITY))
            for copy in copies:
                entries = copy.claims.get("clients") if copy is not None else None
                for entry in entries if isinstance(entries, list) else []:
                    found.append(entry["id"])
        return tuple(dict.fromkeys(found))

    # The write side

    def _judge(
        self, fetched_from: str, issuer: str, kind: str, body: str | None, listed_by: str | None, held: Copy | None
    ) -> tuple[str | None, Copy | None, Mapping[str, object] | None]:
        """SB-0528: the first check a new copy fails, the copy when it fails none, and any alert of SB-0538."""
        if body is None:
            return "fetch-failed", None, None  # SB-0529
        if not address_ok(fetched_from):
            return "address", None, None  # SB-0520
        signed, reason = self._read(body.strip() if isinstance(body, str) else body)
        if signed is None:
            return reason, None, None
        if signed.claims["iss"] != issuer:
            return "issuer", None, None  # SB-0535
        if signed.claims["list"] != kind:
            return "kind", None, None  # SB-0535
        demands = self.signer_demands(issuer, kind, listed_by)
        if demands is None:
            return "signer", None, None
        checked = pki.check(signed.x5c, demands, self.crls, self._holdings.profile, self._holdings.now)
        reason = self._signer_reason(signed, checked, None, held=False)
        if reason is not None:
            return reason, None, None
        copy = self._copy_of(signed, self._holdings.now)
        if held is not None and copy.seq <= held.seq:  # SB-0525
            differs = copy.seq == held.seq and dict(copy.claims) != dict(held.claims)  # SB-0538: the claims, not the bytes
            alert = {"code": "seq-conflict", "issuer": issuer, "list": kind, "seq": copy.seq} if differs else None
            return "sequence", None, alert  # SB-0538
        if self._expired(copy):
            return "expired", None, None  # SB-0531
        return None, copy, None

    def offer(
        self, fetched_from: str, issuer: str, kind: str, body: str | None, listed_by: str | None = None
    ) -> Offered:
        """SB-0520 to SB-0538: take a new copy of a list, or discard it and say what counts afterwards."""
        held = self._copies.get((issuer, kind))
        reason, copy, alert = self._judge(fetched_from, issuer, kind, body, listed_by, held)
        if copy is not None:
            self._copies[(issuer, kind)] = copy
            return Offered("used", None, copy, None)
        if held is None:
            return Offered("absent", reason, None, alert)
        standing = self.standing(held, listed_by)
        if standing.counts:
            return Offered("kept", reason, held, alert)
        return Offered("absent", standing.reason, None, alert)

    def _pinned_at(self, digest: str) -> str | None:
        """SB-0513, SB-0536: a version configured at that hash that a statement which counts pins at that hash."""
        for unit in self._holdings.states:
            for authority in unit.authorities:
                statement = self.statement(authority)
                pins = statement.claims.get("boundary_maps") if statement is not None else None
                for pin in pins if isinstance(pins, list) else []:
                    version = pin.get("version")
                    if pin.get("sha256") == digest and self._configured.get(version) == digest:
                        return version
        return None

    def offer_map(self, fetched_from: str, body: bytes) -> MapOffered:
        """SB-0513, SB-0520, SB-0526, SB-0536: take a boundary-map file for a pin at a configured hash."""
        if not address_ok(fetched_from):
            return MapOffered("absent", "address", None)
        version = self._pinned_at(jose.sha256_b64url(body))
        if version is None:
            return MapOffered("absent", "hash", None)
        try:
            file = read_map(body)
        except ValueError:  # SB-0526: it matches the pin and is not a boundary-map file: not used, and an alert
            return MapOffered("absent", "schema", None, {"code": "not-a-boundary-map", "version": version})
        self._files[version] = file
        if file.unsound:  # SB-5506: a shape that is not a polygon is its editor's to correct; the file is used all the same
            return MapOffered("used", None, file, {"code": "shape-invalid", "version": version, "regions": list(file.unsound)})
        return MapOffered("used", None, file)


def _entries(copy: Copy, member: str, participant: str) -> list[Mapping[str, object]]:
    """Every entry of a list's array whose id is the participant's."""
    entries = copy.claims.get(member)
    if not isinstance(entries, list):
        return []
    return [entry for entry in entries if isinstance(entry, dict) and entry.get("id") == participant]
