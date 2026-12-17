"""What an issuer signs: the statement, the data-client list, the revocation list and the credential.

Each function is pure: it takes `now` and a signer, and returns a compact JWS made with `sbref.jose.sign` whose claims
are valid against the schema. It raises a `ValueError` that names the requirement when the issuer may not sign what
it was asked to: a region its map does not assign to its state (SB-0322, SB-0503), a `seq` not above the last
(SB-0525, SB-1010), a credential outliving its certificate (SB-0311), a withdrawn series reused (SB-1014).
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence

from cryptography import x509

from .. import authz, geo, jose, params, payloads, schemas, trust
from ..maps import BoundaryMap, read_map
from ..state import Signer
from .config import AuthorityConfig

_LIST_SCHEMA = "lists/list.json"
_AUTHORIZATION_SCHEMA = "messages/authorization.json"
_SB_VER = {"core": params.SPEC_CORE}
_SCOPES = ("positions", "identification")


def _sb_ver() -> dict:
    return dict(_SB_VER)


def _check_seq(seq: int, last_seq: int | None) -> None:
    """SB-0525, SB-1010: a new version is used only when its `seq` is higher than the last."""
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        raise ValueError("SB-0500: seq must be a whole number, 0 or more")
    if last_seq is not None and seq <= last_seq:
        raise ValueError(f"SB-0525, SB-1010: seq {seq} is not higher than the last, {last_seq}")


def _signed(claims: dict, typ: str, schema: str, requirement: str, signer: Signer) -> str:
    """Sign claims that are valid against their schema; a claim set that is not valid is never signed."""
    problems = schemas.errors(schema, claims)
    if problems:
        raise ValueError(f"{requirement}: the claims are not valid against {schema}: {problems[0]}")
    return jose.sign(claims, typ, signer.key, signer.x5c)


def _current_map(config: AuthorityConfig) -> BoundaryMap:
    """The file of the current boundary-map version, read from the bytes the config pinned."""
    pin = config.boundary_maps[0]
    if pin.raw is None:
        raise ValueError("SB-0322: the current boundary-map version has no file to check the regions against")
    try:
        return read_map(pin.raw)
    except ValueError as exc:
        raise ValueError(f"SB-0506: the file of {pin.version} is not a boundary-map file: {exc}") from exc


def _assigned(config: AuthorityConfig, region: str, requirement: str) -> None:
    current = _current_map(config)
    assigned = current.assignment.get(region)
    if assigned != config.state:
        raise ValueError(
            f"{requirement}: region {region} is not assigned to state {config.state} by boundary map {current.version}"
        )


def _list_claims(config: AuthorityConfig, signer: Signer, kind: str, now: int, seq: int, next_update: int) -> dict:
    return {
        "iss": signer.own_id, "list": kind, "sb_ver": _sb_ver(), "seq": seq, "iat": now, "next_update": next_update,
    }  # fmt: skip


def statement(config: AuthorityConfig, signer: Signer, now: int, seq: int, last_seq: int | None = None) -> str:
    """SB-0320, SB-0321, SB-0322, SB-0323, SB-0324, SB-0415, SB-0506: the authority statement."""
    _check_seq(seq, last_seq)
    claims = _list_claims(config, signer, "authority-statement", now, seq, now + config.statement_next_update_s)
    if config.statement_exp_s is not None:
        claims["exp"] = now + config.statement_exp_s  # SB-0518
    claims["ca"] = list(config.ca)
    if config.purpose is not None:
        claims["purpose"] = config.purpose
    regions = []
    for entry in config.regions:
        if entry.basis != "ats":
            raise ValueError(f"SB-0322: region {entry.region} has the basis {entry.basis}; in V0 every region is ats")
        _assigned(config, entry.region, "SB-0322")
        if entry.cap is not None and not set(entry.cap) <= set(_SCOPES):
            raise ValueError(f"SB-0323: the cap of region {entry.region} names a scope that does not exist")
        member = {"region": entry.region, "basis": entry.basis}
        if entry.cap is not None:
            member["cap"] = list(entry.cap)
        regions.append(member)
    claims["regions"] = regions
    claims["client_list"] = config.addresses.client_list
    claims["revocation_list"] = config.addresses.revocation_list
    claims["testers"] = [
        {"id": tester.id, "ca": list(tester.ca), "revocation_list": tester.revocation_list}
        for tester in config.testers
    ]
    claims["boundary_maps"] = [
        {"version": pin.version, "url": pin.url, "sha256": pin.sha256} for pin in config.boundary_maps
    ]
    if config.policy_levels:
        claims["policy_levels"] = [
            {"ca": level.ca, "policy": level.policy, "level": level.level} for level in config.policy_levels
        ]
    return _signed(claims, trust.LIST_TYP, _LIST_SCHEMA, "SB-0320", signer)


def client_list(config: AuthorityConfig, signer: Signer, now: int, seq: int, last_seq: int | None = None) -> str:
    """SB-0400, SB-0502, SB-0503, SB-0504: the data-client list."""
    _check_seq(seq, last_seq)
    claims = _list_claims(config, signer, "data-clients", now, seq, now + config.clients_next_update_s)
    if config.clients_exp_s is not None:
        claims["exp"] = now + config.clients_exp_s  # SB-0518
    claims["ca"] = list(config.ca)
    if config.min_level is not None:
        claims["min_level"] = config.min_level
    if config.ois_policy is not None:
        claims["ois_policy"] = {"compliance": config.ois_policy.compliance, "blocked": list(config.ois_policy.blocked)}
    entities = []
    for entity in config.entities:
        member: dict = {"id": entity.id, "revocation_list": entity.revocation_list}
        if entity.ca is not None:
            member["ca"] = list(entity.ca)
        if entity.client_list is not None:
            member["client_list"] = entity.client_list
        entities.append(member)
    claims["entities"] = entities
    listed = []
    for client in config.clients:
        for region in client.regions:
            _assigned(config, region, f"SB-0503 (client {client.id})")
        entry: dict = {
            "id": client.id, "serves": list(client.serves), "regions": list(client.regions),
            "check_in": client.check_in, "versions": [dict(item) for item in client.versions],
            "contacts": dict(client.contacts),
        }  # fmt: skip
        if client.ca is not None:
            entry["ca"] = list(client.ca)
        listed.append(entry)
    claims["clients"] = listed
    return _signed(claims, trust.LIST_TYP, _LIST_SCHEMA, "SB-0502", signer)


def revocation_list(
    config: AuthorityConfig, signer: Signer, now: int, seq: int, last_seq: int | None,
    jtis: Sequence[str], series: Sequence[str],
) -> str:  # fmt: skip
    """SB-0330, SB-0333, SB-0505, SB-1010: the revocation list, with the entries still to be named (the ledger says
    which: SB-1013)."""
    _check_seq(seq, last_seq)
    claims = _list_claims(config, signer, "revocations", now, seq, now + config.revocations_next_update_s)
    claims["exp"] = now + config.revocations_exp_s  # SB-0505
    claims["jtis"] = list(jtis)
    claims["series"] = list(series)
    return _signed(claims, trust.LIST_TYP, _LIST_SCHEMA, "SB-0330", signer)


def _signing_certificate(signer: Signer) -> x509.Certificate:
    return x509.load_der_x509_certificate(signer.x5c[0])


def credential(
    config: AuthorityConfig, signer: Signer, now: int, *, sub: str, jti: str, series: str, regions: Sequence[str],
    polygons: Sequence[Mapping[str, object]], scopes: Sequence[str], exp: int, delegable: bool, retention: str,
    use: str | None = None, nbf: int | None = None, withdrawn_series: Collection[str] = (),
) -> str:  # fmt: skip
    """SB-0300 to SB-0307, SB-0309, SB-0311, SB-1014: a credential; `jti` and `series` are given by the caller (a
    reissue passes the series of the one it replaces and a new `jti`, SB-0302)."""
    if series in withdrawn_series:
        raise ValueError(f"SB-1014: series {series} was withdrawn and is not reused; issue in a new series")
    nbf = now if nbf is None else nbf
    certificate = _signing_certificate(signer)
    start, end = int(certificate.not_valid_before_utc.timestamp()), int(certificate.not_valid_after_utc.timestamp())
    if exp <= nbf:
        raise ValueError("SB-0300: exp must be after nbf")
    if nbf < start or exp > end:
        raise ValueError(  # SB-0311
            f"SB-0311: validity {nbf} to {exp} is not inside the signing certificate's, {start} to {end}"
        )
    claimed = {entry.region: entry for entry in config.regions}
    for region in regions:
        entry = claimed.get(region)
        # READING R2-2: SB-0322 and SB-0503 speak of the statement and the list; for a credential the text says the
        # regions "its authority may grant" (section 3), which are the statement's. A credential naming another
        # region would count for nothing at a receiver, so it is refused.
        if entry is None:
            raise ValueError(f"SB-0322: region {region} is not one of the statement's regions")
        _assigned(config, region, "SB-0322")
        if entry.cap is not None and not set(scopes) <= set(entry.cap):
            raise ValueError(f"SB-0323: scopes {sorted(set(scopes) - set(entry.cap))} exceed the cap of region {region}")
    for drawn in polygons:
        shape = payloads.polygon(drawn)
        if geo.edges_cross(shape) or geo.repeated_vertex(shape):
            raise ValueError("SB-0306: a polygon has crossing edges or a repeated vertex")
    airspace: dict = {}
    if regions:
        airspace["regions"] = list(regions)
    if polygons:
        airspace["polygons"] = [dict(drawn) for drawn in polygons]
    claims: dict = {
        "iss": signer.own_id, "sub": sub, "jti": jti, "sb_ver": _sb_ver(), "series": series,
        "purpose": authz.PURPOSE, "iat": now, "nbf": nbf, "exp": exp, "airspace": airspace,
        "scopes": list(scopes), "delegable": delegable, "retention": retention,
    }  # fmt: skip
    if use is not None:
        claims["use"] = use
    return _signed(claims, authz.TYP, _AUTHORIZATION_SCHEMA, "SB-0300", signer)
