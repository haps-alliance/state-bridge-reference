"""Lists and boundary-map files received as new copies, and the lists a receiver holds.

The checks of a list copy, each with one reason:
address (SB-0520); form and schema (SB-0535); issuer and kind (SB-0535); version (SB-0527); signer
(SB-0254, SB-0521 to SB-0524); sequence (SB-0525); the signer's certificate over time (SB-0532, SB-0533,
SB-1015, SB-1022, SB-1023); expiry (SB-0531, SB-0153). A new copy that fails one is discarded and the copy held
kept (SB-0528); a failed fetch keeps the last good copy until its own expiry (SB-0529).

A list in a context's `lists` carries no fetch time, so its signer's certificate is judged as of a copy fetched
at an unknown time: an expired certificate drops it, and so does a revoked one whatever the CRL entry says (the
exception of SB-0533 needs a fetch time). A copy whose signer's CA has a CRL past its grace, or none held, fails the
signer check, held or new, and so counts as absent (SB-0263, decision 0059). A vector that tests the exception holds the copy in `held_copies`,
which gives each copy's `fetched_at`.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from .. import certcheck, geometry, jws, payloads
from . import envelope

if TYPE_CHECKING:
    from .held import Held

LIST_TYP = "sb-list+jwt"
LEEWAY = envelope.LEEWAY  # P-01, SB-0153
DATA_CLIENTS, REVOCATIONS, ENTITY_CLIENTS, STATEMENT = "data-clients", "revocations", "entity-clients", "authority-statement"


@dataclass
class Revoked:
    """A certificate of the signer's path that a CRL lists, with what its entry says."""
    entry: dict  # as certcheck.revoked_entry gives it: its revocation time, invalidity date and reason

    @property
    def invalidity(self) -> int | None:
        """The compromise date the entry gives, if any."""
        return self.entry["invalidity_date"]


@dataclass
class Signer:
    ok: bool = False  # the signature and the certificate check hold, apart from the dates and the CRL status
    expired: bool = False
    revoked: list[Revoked] = field(default_factory=list)
    crls: list[tuple[str, int]] = field(default_factory=list)  # the CRL of each CA of its path that was consulted, as (issuer, number)


@dataclass
class Examined:
    claims: dict | None
    reason: str | None
    signer: Signer = field(default_factory=Signer)


def _https(url: object) -> bool:
    """The part of the endpoint rule (SB-0546) that SB-0547 leaves under test anchors: an https address."""
    if not isinstance(url, str):
        return False
    parts = urlsplit(url)
    return parts.scheme == "https" and bool(parts.hostname)


def _core_supported(held: Held, sb_ver: dict) -> bool:
    """The core major version only: the fields and profiles a receiver does not know are ignored (SB-0527)."""
    if not isinstance(sb_ver, dict) or not isinstance(sb_ver.get("core"), str):
        return False  # not a version at all; the schema check refuses it too
    major = sb_ver["core"].split(".")[0]
    return any(v["core"].split(".")[0] == major for v in held.context.get("supported_versions", []))


def _entity_entries(listings: list[dict], iss: str) -> list[tuple[dict, dict]]:
    return [(dc, e) for dc in listings for e in dc.get("entities", []) if e["id"] == iss]


def _candidates(held: Held, iss: str, kind: str, listings: list[dict], listed_by: str | None) -> list[tuple[list, list[str]]]:
    """The (trust anchors, named CAs) a copy's signer may pass, by the kind of its issuer: the authority configured
    for its state (SB-0521, SB-0522), an entity a data-client list files (SB-0523), a tester a statement names (SB-0524).
    `iss` and `kind` are those the copy is fetched or loaded as, never the copy's own claims."""
    state = held.state_of(iss)
    if state is not None:
        return [(state.anchors, state.cas)] if kind in (STATEMENT, DATA_CLIENTS, REVOCATIONS) else []
    found: list[tuple[list, list[str]]] = []
    anchors = held.anchors_for(iss)
    for dc, entry in _entity_entries([x for x in listings if listed_by in (None, x["iss"])], iss):
        if kind == REVOCATIONS or (kind == ENTITY_CLIENTS and "client_list" in entry):
            found.append((anchors, entry.get("ca", dc["ca"])))
    if kind == REVOCATIONS:
        for authority, statement in held.statements.items():
            if listed_by in (None, authority):
                found += [(anchors, t["ca"]) for t in statement.get("testers", []) if t["id"] == iss]
    return found


def _check_signer(held: Held, parsed: jws.Parsed, iss: str, anchors: list, named_cas: list[str]) -> Signer:
    """The signer's certificate check of section 2 and the signature, for the participant `iss` the copy is fetched
    or loaded as. The certificate's dates and its CRL status do not fail it (they are check 7): a certificate that
    fails only on those is reported as expired or revoked."""
    header = parsed.header
    try:
        chain = certcheck.decode_x5c(header["x5c"])
    except (ValueError, TypeError, KeyError):
        return Signer()
    if not envelope.thumbprint_matches(header) or not jws.verify(parsed, chain[0].public_key()):
        return Signer()

    def run(at: int, crls: list) -> certcheck.CertResult:
        return certcheck.check_certificate(
            header["x5c"], at, anchors, crls, participant=iss, named_cas=named_cas, min_level=None,
            eku_oid=held.eku_oid, levels=held.levels)

    def revoked_outcome(res: certcheck.CertResult, at: int, expired: bool) -> Signer:
        """The signer whose path holds revoked certificates, each read by its own CRL entry; ok if only that fails."""
        revoked, excused = [], {}
        for cert, issuer in zip(res.path, res.path[1:]):
            crl = certcheck.crl_for(held.crls, issuer)
            entry = crl.get_revoked_certificate_by_serial_number(cert.serial_number) if crl is not None else None
            if entry is None:
                continue
            revoked.append(Revoked(entry=certcheck.revoked_entry(cert, entry)))
            excused.setdefault(cert.issuer, set()).add(cert.serial_number)
        crls = [certcheck.ExcusingCrl(crl, excused[crl.issuer]) if crl.issuer in excused else crl for crl in held.crls]
        again = run(at, crls)
        return Signer(ok=True, expired=expired, revoked=revoked, crls=again.crls_used) if again.ok else Signer()

    result = run(held.time, held.crls)
    if result.ok:
        return Signer(ok=True, crls=result.crls_used)
    leaf = chain[0]
    if result.reason == "dates" and held.time > leaf.not_valid_after_utc.timestamp() + LEEWAY:
        # Judged again at the middle of the validity the path shares: only the dates may have failed.
        low = max(c.not_valid_before_utc.timestamp() for c in result.path)
        high = min(c.not_valid_after_utc.timestamp() for c in result.path)
        at = int((low + high) / 2)
        middle = run(at, held.crls) if low < high else None
        if middle is not None and middle.ok:
            return Signer(ok=True, expired=True, crls=middle.crls_used)
        if middle is not None and middle.reason == "revoked":  # expired and revoked: the reasons are ordered by `_signer_over_time`
            return revoked_outcome(middle, at, True)
        return Signer()
    if result.reason == "revoked":
        return revoked_outcome(result, held.time, False)
    return Signer()


def _signer_of(held: Held, parsed: jws.Parsed, issuer: str | None, kind: str | None, listings: list[dict],
               listed_by: str | None) -> Signer:
    """Check 5, keyed on the issuer and kind the copy is fetched or loaded as (SB-0522 to SB-0524), and on the
    copy's own claims only when it is loaded with none given."""
    iss, kind = issuer or parsed.claims["iss"], kind or parsed.claims["list"]
    verdicts = [_check_signer(held, parsed, iss, anchors, cas) for anchors, cas in _candidates(held, iss, kind, listings, listed_by)]
    ok = [v for v in verdicts if v.ok]
    clean = [v for v in ok if not v.expired and not v.revoked]
    return (clean or ok or [Signer()])[0]


def _examine(held: Held, text: str, kind: str | None, issuer: str | None, listings: list[dict],
             listed_by: str | None) -> Examined:
    """Checks 2 to 5: form, schema, issuer and kind, version, signer."""
    parsed = envelope.read(text, LIST_TYP, held.schemas)
    if parsed is None:
        return Examined(None, "form")
    claims = parsed.claims
    if held.schemas.errors("lists/list.json", claims):
        return Examined(None, "schema")
    if issuer is not None and claims["iss"] != issuer:
        return Examined(None, "issuer")
    if kind is not None and claims["list"] != kind:
        return Examined(None, "kind")
    if not _core_supported(held, claims["sb_ver"]):
        return Examined(None, "version")
    signer = _signer_of(held, parsed, issuer, kind, listings, listed_by)
    if not signer.ok:
        return Examined(None, "signer")
    return Examined(claims, None, signer)


def _signer_over_time(held: Held, signer: Signer, fetched_at: int | None) -> str | None:
    """Check 7: an expired certificate (SB-0532); a revoked one, or one on hold (SB-1015), unless the copy was
    fetched before the time the CRL entry keeps copies from: its invalidity date, or, with none, its revocation time when
    its reason is superseded or cessation of operation (SB-0533, SB-1022, decision 0058); always when it keeps none (SB-1023)."""
    for r in signer.revoked:  # the order of reasons when a signer fails in several ways: revoked before expired (README)
        before = certcheck.kept_before(r.entry)
        if before is None or fetched_at is None or fetched_at >= before:
            return "signer-revoked"
    if signer.expired:
        return "signer-expired"
    return None


def _expired(held: Held, claims: dict) -> bool:
    """Check 8: more than the leeway past `exp` (SB-0531, SB-0153)."""
    return "exp" in claims and held.time > claims["exp"] + LEEWAY


def _data_client_lists(held: Held) -> list[dict]:
    """The newest data-client list of each authority among the lists the receiver holds."""
    return [dc for dc in (held.latest_list(DATA_CLIENTS, a) for a in dict.fromkeys(
        x["iss"] for x in held.lists if x.get("list") == DATA_CLIENTS)) if dc]


def load_held(held: Held, texts: list[str]) -> list[dict]:
    """The claims of the lists a receiver holds, in context order. A copy counts only when it passes the checks
    that need no other copy: form, schema, version and signer, and its signer's certificate over time. An
    authority's lists count only from an authority whose statement is trusted (decision 0028); an entity's from
    one that a trusted data-client list files (SB-0523); a tester's from one that a trusted statement names (SB-0524)."""
    items: list[tuple[str, dict]] = []
    for text in texts:
        try:
            items.append((text, jws.parse(text).claims))
        except jws.JwsError:
            continue
    kept: dict[int, dict] = {}

    def keep(i: int, listings: list[dict]) -> None:
        text, c = items[i]
        ex = _examine(held, text, None, None, listings, None)
        if ex.reason is None:
            over_time = _signer_over_time(held, ex.signer, None)
            held.list_crls[(ex.claims["list"], ex.claims["iss"], ex.claims["seq"])] = list(ex.signer.crls)
            if over_time is None:
                kept[i] = ex.claims
            elif over_time == "signer-revoked":  # counts as absent; its seq is kept (decision 0055, point 20)
                held.barred.append(ex.claims)

    for i, (_, c) in enumerate(items):  # the authorities' own lists first
        if c.get("list") in (DATA_CLIENTS, REVOCATIONS) and c.get("iss") in held.statements:
            keep(i, [])
    newest: dict[str, dict] = {}
    for c in kept.values():
        if c["list"] == DATA_CLIENTS and c["seq"] >= newest.get(c["iss"], {"seq": -1})["seq"]:
            newest[c["iss"]] = c
    for i, (_, c) in enumerate(items):  # then the entities' and the testers'
        if i not in kept and c.get("list") in (REVOCATIONS, ENTITY_CLIENTS) and held.state_of(c.get("iss")) is None:
            keep(i, list(newest.values()))
    return [kept[i] for i in sorted(kept)]


def verify_copy(held: Held, text: str, kind: str | None = None, issuer: str | None = None) -> tuple[dict | None, str | None]:
    """One new copy's claims and None, or None and a reason: form, schema, issuer, kind, version or signer.
    The checks that compare it with a copy held, or with the time, are the ones compute_list adds."""
    ex = _examine(held, text, kind, issuer, _data_client_lists(held), None)
    return (ex.claims, None) if ex.reason is None else (None, ex.reason)


def _identity(c: dict) -> dict:
    return {"issuer": c["iss"], "list": c["list"], "seq": c["seq"]}


def compute_list(vector: dict, held: Held) -> dict:
    """A new copy of a list: used, kept or absent (SB-0254, SB-0520 to SB-0533, SB-0535)."""
    inp = vector["input"]
    as_ = inp["as"]
    kind, issuer, listed_by = as_["list"], as_["issuer"], as_.get("listed_by")
    listings = _data_client_lists(held)
    # The copies held before this one arrived, each with its fetch time: (claims, why it stopped counting).
    copies: list[tuple[dict, str | None]] = []
    for entry in held.context.get("held_copies", []):
        text = held.read(entry["list"]).decode("ascii").strip()
        ex = _examine(held, text, kind, issuer, listings, listed_by)
        if ex.reason is None:
            why = _signer_over_time(held, ex.signer, entry.get("fetched_at")) or ("expired" if _expired(held, ex.claims) else None)
            copies.append((ex.claims, why))
    # One copy per issuer and kind wherever it was fetched (decision 0055, point 19): the lists the context holds count with
    # the held copies, as do the statement and, as absent but barring, those whose signer is revoked (point 20).
    known = [c for c, _ in copies]
    for c in [*held.lists, *([held.statements[issuer]] if kind == STATEMENT and issuer in held.statements else [])]:
        if c.get("iss") == issuer and c.get("list") == kind and c not in known:
            copies.append((c, "expired" if _expired(held, c) else None))
    for c in held.barred:
        if c.get("iss") == issuer and c.get("list") == kind and c not in known:
            copies.append((c, "signer-revoked"))
    counting = [c for c, why in copies if why is None]
    best = max(counting, key=lambda c: c["seq"]) if counting else None
    stopped = max((x for x in copies if x[1]), key=lambda x: x[0]["seq"])[1] if any(why for _, why in copies) else None

    def failed(reason: str, **extra) -> dict:
        if best is not None:
            return {"outcome": "kept", "reason": reason, "held": _identity(best), **extra}
        return {"outcome": "absent", "reason": stopped or reason, "held": None, **extra}

    body = inp.get("body")
    if body is None:  # a failed fetch (SB-0529)
        return failed("fetch-failed")
    if not _https(inp["fetched_from"]):  # SB-0520
        return failed("address")
    ex = _examine(held, body, kind, issuer, listings, listed_by)
    if ex.reason:
        return failed(ex.reason)
    claims = ex.claims
    # A new copy whose signer's certificate fails anything, expiry and revocation included, is discarded: the
    # compromise-date exception of SB-0533 is for a copy already held (decision 0050, point 7).
    reason = _signer_over_time(held, ex.signer, None) or ("expired" if _expired(held, claims) else None)
    if reason is None and any(claims["seq"] <= c["seq"] for c, _ in copies):  # SB-0525
        reason = "sequence"
    if reason:
        # Two copies of one issuer and kind with the same seq that differ: the new one is discarded, and flagged (point 19).
        clash = any(claims["seq"] == c["seq"] and claims != c for c, _ in copies)
        return failed(reason, **({"alert": {"code": "seq-conflict", "issuer": issuer, "list": kind, "seq": claims["seq"]}} if clash else {}))
    return {"outcome": "used", "held": _identity(claims)}


def compute_boundary_map(vector: dict, held: Held) -> dict:
    """A boundary-map file received: judged by its SHA-256 alone (SB-0526, SB-0536; decision 0034 point 2, hosting
    confers no trust). It is used for version V when its hash equals a pin of V in some trusted statement and the
    hash the receiver configured for V; a pin at another hash does not count (SB-0536). Only the scheme of the
    address is tested (SB-0520). The receiver holds no file of the version (SB-0513), and a file that fails is
    discarded with nothing kept (SB-0528). A file that matches its pin and fails the boundary-map schema is absent,
    reason `schema`, with the alert not-a-boundary-map (SB-0526); one that is used and holds a shape that is not a
    polygon raises the alert shape-invalid, naming the regions (SB-5506)."""
    inp = vector["input"]
    if not _https(inp["fetched_from"]):  # SB-0520
        return {"outcome": "absent", "reason": "address", "held": None}
    digest = jws.b64url(hashlib.sha256(inp["body"].encode("utf-8")).digest())
    pins = [m for st in held.statements.values() for m in st["boundary_maps"]]
    for pin in pins:
        if digest == pin["sha256"] == held.map_hashes.get(pin["version"]):
            version = pin["version"]
            try:
                file = json.loads(inp["body"])
            except ValueError:
                file = None
            if file is None or held.schemas.errors("lists/boundary-map.json", file):  # SB-0526: a file that matches its pin and is not one
                return {"outcome": "absent", "reason": "schema", "held": None, "alert": {"code": "not-a-boundary-map", "version": version}}
            out = {"outcome": "used", "held": {"version": version, "sha256": digest}}
            # SB-5506: a shape with crossing edges, a repeated vertex or a closed ring raises an alert, and the file is still used.
            bad = [r["region"] for r in file["regions"] if any(geometry.valid_polygon(payloads.read_polygon(p)) is not None for p in r["shape"])]
            if bad:
                out["alert"] = {"code": "shape-invalid", "version": version, "regions": bad}
            return out
    return {"outcome": "absent", "reason": "hash", "held": None}
