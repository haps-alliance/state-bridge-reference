"""What the verifier holds for one vector: anchors, CRLs, lists, boundary maps and the fleet, read from files."""
from __future__ import annotations

import base64
import copy
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509

from .. import certcheck, jws
from ..paths import vectors_dir
from ..schemas import Schemas
from ..world import load_world
from . import lists as _lists

LIST_TYP = "sb-list+jwt"


@dataclass
class StateConfig:
    """What a receiver is configured with for one state (decisions 0035, 0036): its authorities, its trust
    anchors and the CAs a statement's authority must run through."""
    code: str  # the state's code, the assigner of its participants' IDs (decision 0044)
    authorities: list[str]
    anchors: list[x509.Certificate]
    cas: list[str]


@dataclass
class Listing:
    """One list entry that names a client, read in its own state's terms (decisions 0042, 0043)."""
    authority: str  # the state authority whose data-client list is the root of this listing
    entry: dict
    ca: list[str]  # the entry's own CAs, else those of the list that holds it
    min_level: str | None  # always the state's data-client list's (an entity client list has none)
    entity: str | None  # the entity whose client list this is, or None for the data-client list itself


@dataclass
class Held:
    root: Path
    world: dict
    context: dict
    schemas: Schemas
    time: int
    anchors: list[x509.Certificate]
    crls: list[x509.CertificateRevocationList]
    lists: list[dict]
    boundary_maps: dict[str, dict]
    fleet: dict
    # The receiver's configured SHA-256 of each boundary-map version (decision 0044, SB-0536): the base64url
    # hash of the file the context gives for it.
    map_hashes: dict[str, str] = field(default_factory=dict)
    # The authority statements this receiver trusts (decision 0028): authority ID to its latest verified
    # statement, in the order the context lists them. An unverifiable or unlisted statement is simply absent.
    statements: dict[str, dict] = field(default_factory=dict)
    states: list[StateConfig] = field(default_factory=list)
    # What the checks consulted, in first-used order, for relied_on.
    used_client_lists: list[tuple[str, int]] = field(default_factory=list)
    used_crls: list[tuple[str, int]] = field(default_factory=list)
    used_revocation_lists: list[tuple[str, int]] = field(default_factory=list)
    used_statements: list[tuple[str, int]] = field(default_factory=list)
    # The claims of copies held whose signer's certificate is revoked: they count as absent, and their `seq` still bars
    # a new copy that is not higher (decision 0055, point 20).
    barred: list[dict] = field(default_factory=list)
    # The CRLs behind the signer of each list copy held, as (issuer, CRL number): the CRL of every CA on its signer's path,
    # by (kind, issuer, seq). A list `relied_on` names brings these into `relied_on.crls` (SB-0682, SB-0907).
    list_crls: dict[tuple[str, str, int], list[tuple[str, int]]] = field(default_factory=dict)
    # SB-1025: the authorizations of the request that were verified with success, by `jti`, with the time each was first verified.
    verified: dict[str, int] = field(default_factory=dict)

    def read(self, rel: str) -> bytes:
        """A file of the vectors folder, by the path a vector's context gives (relative to that folder)."""
        return (vectors_dir(self.root) / rel).read_bytes()

    @property
    def eku_oid(self) -> str:
        return self.world["pki"]["message_signing_eku"]

    @property
    def levels(self) -> dict[str, str]:
        return self.world["pki"]["levels"]

    def counting_pins(self, statement: dict) -> list[str]:
        """The versions a statement pins at the hash this receiver configured, in the statement's order (SB-0536)."""
        return [m["version"] for m in statement["boundary_maps"] if self.map_hashes.get(m["version"]) == m.get("sha256")]

    def pinned_by_any(self) -> set[str]:
        """The boundary-map versions some trusted statement pins at the configured hash."""
        return {v for st in self.statements.values() for v in self.counting_pins(st)}

    def state_by_code(self, code: str) -> StateConfig | None:
        return next((st for st in self.states if st.code == code), None)

    def unconfigured_assigner(self, participant: str) -> str | None:
        """The assigner a participant ID names when the receiver is configured with no state of that code, so that it
        holds no anchors for it (decision 0055, point 17); None for `test`, for a configured state and for an ID that
        is not of the form urn:sb:<assigner>:<name>."""
        parts = participant.split(":")
        assigner = parts[2] if len(parts) > 3 and parts[0] == "urn" and parts[1] == "sb" else None
        return assigner if assigner and assigner != "test" and self.state_by_code(assigner) is None else None

    def anchors_for(self, participant: str) -> list[x509.Certificate]:
        """The trust anchors for the state a participant ID names (SB-0257): the assigner is the third field of
        urn:sb:<assigner>:<name>; `test` is the trial's anchors, another assigner the anchors of the configured
        state with that code, and none if there is no such state."""
        parts = participant.split(":")
        assigner = parts[2] if len(parts) > 3 and parts[0] == "urn" and parts[1] == "sb" else None
        if assigner == "test":
            return self.anchors
        state = self.state_by_code(assigner) if assigner else None
        return state.anchors if state else []

    def latest_list(self, kind: str, issuer: str) -> dict | None:
        found = [x for x in self.lists if x.get("list") == kind and x.get("iss") == issuer
                 and not (kind == "entity-clients" and "exp" in x and self.time > x["exp"])]
        return max(found, key=lambda x: x["seq"]) if found else None

    def listings_of(self, participant: str) -> list[Listing]:
        """Every listing that names the participant: on a state's data-client list, or on the client list of an
        entity that list names with a `client_list` (decisions 0042, 0043)."""
        found: list[Listing] = []
        for authority in dict.fromkeys(x["iss"] for x in self.lists if x.get("list") == "data-clients"):
            dc = self.latest_list("data-clients", authority)
            for e in dc["clients"]:
                if e["id"] == participant:
                    found.append(Listing(authority, e, e.get("ca", dc["ca"]), dc.get("min_level"), None))
            for ent in dc.get("entities", []):
                ec = self.latest_list("entity-clients", ent["id"]) if "client_list" in ent else None
                for e in (ec or {}).get("clients", []):
                    if e["id"] == participant:
                        found.append(Listing(authority, e, e.get("ca", ec["ca"]), dc.get("min_level"), ent["id"]))
        return found

    def listing_result(self, x5c: list[str], participant: str, listings: list[Listing]) -> certcheck.CertResult | None:
        """The certificate result of the first listing the certificate passes (through its CA, at its level, under
        the anchors of the state the ID names), or None."""
        anchors = self.anchors_for(participant)
        for ls in listings:
            statement = self.statements.get(ls.authority)
            result = self.check_cert(x5c, participant, ls.ca, ls.min_level, anchors=anchors,
                                     policy_levels=statement.get("policy_levels") if statement else None)
            if result.ok:
                return result
        return None

    def revocation_list(self, issuer: str) -> dict | None:
        found = [x for x in self.lists if x.get("list") == "revocations" and x.get("iss") == issuer]
        return max(found, key=lambda x: x["seq"]) if found else None

    def client_list_of(self, authority: str) -> dict | None:
        found = [x for x in self.lists if x.get("list") == "data-clients" and x.get("iss") == authority]
        return max(found, key=lambda x: x["seq"]) if found else None

    def state_of(self, authority: str) -> StateConfig | None:
        return next((st for st in self.states if authority in st.authorities), None)

    def note(self, used: list, item: tuple) -> None:
        if item not in used:
            used.append(item)

    def relied_crls(self, statements: list, client_lists: list, revocation_lists: list) -> list[tuple[str, int]]:
        """The CRLs relied on (SB-0682): those the checks consulted, then those behind the signer of each list `relied_on`
        names (each given as (issuer, seq)), each once."""
        found = list(self.used_crls)
        named = [("authority-statement", s) for s in statements] + [(k, c) for c in client_lists for k in ("data-clients", "entity-clients")] \
            + [("revocations", r) for r in revocation_lists]
        for kind, (issuer, seq) in named:
            for item in self.list_crls.get((kind, issuer, seq), []):
                if item not in found:
                    found.append(item)
        return found

    def record_verified(self, jti: str, compact: str) -> None:
        """An authorization verified with success: the record of its first verification, kept as it was when one is held (the
        earliest, never overwritten), else the receiver's clock now (SB-1025)."""
        earlier = self.first_verified(compact)
        self.verified.setdefault(jti, earlier if earlier is not None else self.time)

    def first_verified(self, compact: str) -> int | None:
        """When this receiver first verified and cached this exact authorization (SB-1022), from the context's
        `verified_authorizations`, matched by the compact JWS and never by `jti`; the earliest record if several."""
        times = [r["first_verified"] for r in self.context.get("verified_authorizations", []) if r["authorization"] == compact]
        return min(times) if times else None

    def check_cert(self, x5c: list[str], participant: str, named_cas: list[str] | None, min_level: str | None, *,
                   anchors: list[x509.Certificate] | None = None, policy_levels: list[dict] | None = None,
                   authorization: str | None = None) -> certcheck.CertResult:
        """The certificate check, under the anchors of the state the participant ID names unless `anchors` is given
        (decision 0054: every participant, an OIS and a tester too). With `authorization` (its compact JWS), a revocation the record of first
        verification excuses does not fail it (SB-1022, SB-1023): the check runs again with those CRL entries not
        counted, and its result is the one returned."""
        def run(wrap=lambda crls: crls) -> certcheck.CertResult:
            return certcheck.check_certificate(
                x5c, self.time, self.anchors_for(participant) if anchors is None else anchors, wrap(self.crls), participant=participant,
                named_cas=named_cas, min_level=min_level, eku_oid=self.eku_oid, levels=self.levels,
                policy_levels=policy_levels)

        result = run()
        if authorization is not None:
            result = certcheck.excused_check(result, self.first_verified(authorization), run)
        for item in result.crls_used:
            self.note(self.used_crls, item)
        return result


def _verified_statement(h: Held, text: str, state: StateConfig) -> dict | None:
    """The claims of an authority statement that verifies as a list: its signature, and its certificate
    checked for its issuer against the state's anchors, with the state's CAs as the named ones. None when anything fails."""
    try:
        parsed = jws.parse(text)
        claims, header = parsed.claims, parsed.header
        if h.schemas.errors("common/jws-header.json", header) or header.get("typ") != LIST_TYP:
            return None
        if claims.get("list") != "authority-statement" or h.schemas.errors("lists/list.json", claims):
            return None
        if claims["iss"] not in state.authorities:
            return None
        der = base64.b64decode(header["x5c"][0], validate=True)
        # Not through check_cert: the CRLs of a statement's signer are relied on only when `relied_on` names the statement.
        result = certcheck.check_certificate(
            header["x5c"], h.time, state.anchors, h.crls, participant=claims["iss"], named_cas=state.cas,
            min_level=None, eku_oid=h.eku_oid, levels=h.levels)
        if header["x5t#S256"] != jws.thumbprint(der) or not result.ok or not jws.verify(parsed, result.path[0].public_key()):
            return None
        h.list_crls[("authority-statement", claims["iss"], claims["seq"])] = list(result.crls_used)
        return claims
    except (jws.JwsError, KeyError, IndexError, ValueError):
        return None


EMPTY_FLEET = {"operators": [], "flights": [], "cooperative_zones": []}


def load(vector: dict, root: Path) -> Held:
    ctx = vector["context"]
    h = Held(
        root=root, world=load_world(root), context=ctx, schemas=Schemas(root), time=ctx["time"],
        anchors=[], crls=[], lists=[], boundary_maps={}, fleet=copy.deepcopy(EMPTY_FLEET))
    h.anchors = [certcheck.load_certificate(h.read(p)) for p in ctx.get("trust_anchors", [])]
    h.crls = [certcheck.load_crl(h.read(p)) for p in ctx.get("crls", [])]
    maps = {v: h.read(p) for v, p in ctx.get("boundary_maps", {}).items()}
    h.boundary_maps = {v: json.loads(data) for v, data in maps.items()}
    h.map_hashes = {v: jws.b64url(hashlib.sha256(data).digest()) for v, data in maps.items()}
    if "fleet" in ctx:
        h.fleet = json.loads(h.read(ctx["fleet"]))
    for unit in ctx.get("states", []):
        state = StateConfig(
            code=unit["code"], authorities=list(unit["authorities"]),
            anchors=[certcheck.load_certificate(h.read(p)) for p in unit["anchors"]],
            cas=list(unit["cas"]))
        h.states.append(state)
        for p in unit["statements"]:
            claims = _verified_statement(h, h.read(p).decode("ascii").strip(), state)
            if claims is not None and claims["seq"] >= h.statements.get(claims["iss"], {"seq": -1})["seq"]:
                h.statements[claims["iss"]] = claims
    texts = [h.read(p).decode("ascii").strip() for p in ctx.get("lists", [])]
    h.lists = _lists.load_held(h, texts)
    return h
