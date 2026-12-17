"""Check-ins: the data client's side, the OIS's receipt and the OIS's plan.

Written from the requirements of sections 4 and 5, with section 1's envelope rules and section 9's codes. Expected
outcomes of the TV-CI vectors are written first, from the requirements, never from this module.
"""
from __future__ import annotations

import hashlib
import json

from cryptography import x509

from .. import geometry, jws, payloads
from . import areas, envelope
from .envelope import LEEWAY, refusal
from .held import Held, Listing
from .client import PROBLEM_PREFIX, PROBLEM_TYP

CHECK_IN_TYP = "sb-check-in+jwt"
RECEIPT_TYP = "sb-check-in-receipt+jwt"
COMPLIANCE_TYP = "sb-compliance+jwt"
LEASE_S = 86_400  # P-18
MIN_INTERVAL_S = 60  # P-21
MAX_ENDPOINTS = 4  # P-20
CHECK_IN_PATH = "/statebridge/v0/check-ins"
FAULT_PATH = "/statebridge/v0/fault-reports"
_PLACEHOLDER_ENDPOINT = "https://placeholder.example.test"


def _step(code: str, status: int, step: int, signed: bool = False, **extra) -> dict:
    return refusal(code, status, signed, step=step, **extra)


# --- The client's side -----------------------------------------------------------------------------------------


def _endpoints_ok(endpoints) -> bool:
    """SB-0546 as far as SB-0547 leaves it standing: 1 to 4 endpoints (P-20), each an https address."""
    return (isinstance(endpoints, list) and 1 <= len(endpoints) <= MAX_ENDPOINTS and len(set(map(str, endpoints))) == len(endpoints)
            and all(isinstance(e, str) and e.startswith("https://") for e in endpoints))


def _manifest_versions(manifest: list[dict]) -> list[dict]:
    """The versions a client lists, without status or sunset (SB-0554, section 9's table)."""
    out = []
    for entry in manifest:
        v = {"core": entry["core"]}
        if "profiles" in entry:
            v["profiles"] = entry["profiles"]
        out.append(v)
    return out


def _step2(held: Held, body: str):
    """Format, version, audience, time, replay, lease, endpoints. Returns (parsed, claims, check_out) or a refusal."""
    ctx, time = held.context, held.time
    parsed = envelope.read(body, CHECK_IN_TYP, held.schemas)
    if parsed is None:
        return _step("malformed", 400, 2)
    claims = parsed.claims
    check_out = claims.get("check_out") is True
    manifest = ctx["manifest"]
    # The version before the rest of the claims (decision 0048, point 2): another major may change anything.
    status = envelope.version_status(claims.get("sb_ver"), manifest, held.schemas)
    if status == "malformed":
        return _step("malformed", 400, 2)
    if status == "unsupported-version" and not check_out:
        return _step("unsupported-version", 400, 2, versions=_manifest_versions(manifest))
    # The endpoints are judged by SB-0546 below; the schema sees a valid stand-in for them.
    shadow = dict(claims)
    if isinstance(shadow.get("endpoints"), list):
        shadow["endpoints"] = [_PLACEHOLDER_ENDPOINT]
    if held.schemas.errors("messages/check-in.json", shadow):
        return _step("malformed", 400, 2)
    if claims["aud"] != ctx["client"]:
        return _step("unauthenticated", 401, 2)
    if envelope.skewed(claims["iat"], time):
        return _step("clock-skew", 401, 2, time=time)
    if envelope.replayed(claims["jti"], ctx.get("replay", []), time):
        return _step("unauthenticated", 401, 2)
    if not check_out:
        if claims["lease_until"] != claims["iat"] + LEASE_S:
            return _step("malformed", 400, 2)
        if not _endpoints_ok(claims["endpoints"]):
            return _step("malformed", 400, 2)
    return parsed, claims, check_out


def _name_list(texts: list[str]) -> list[x509.Name]:
    names = []
    for text in texts:
        try:
            names.append(x509.Name.from_rfc4514_string(text))
        except ValueError:
            continue
    return names


def _runs_through(path: list[x509.Certificate], cas: list[str]) -> bool:
    """SB-0422: some CA above the leaf of the path is one of the named CAs, compared as parsed names."""
    named = _name_list(cas)
    return any(cert.subject in named for cert in path[1:])


def _tester_list(held: Held, tester: str) -> dict | None:
    """The claims of the revocation list the receiver holds for a tester (context tester_lists), or None. Held
    lists are taken as verified when they were received (W1-LIST); only their issuer and kind are checked here."""
    rel = held.context.get("tester_lists", {}).get(tester)
    if rel is None:
        return None
    try:
        claims = jws.parse(held.read(rel).decode("ascii").strip()).claims
    except (jws.JwsError, OSError, ValueError):
        return None
    if claims.get("iss") != tester or claims.get("list") != "revocations":
        return None
    return claims


def _compliance_valid(held: Held, compact: str, check_in: dict, signer_path: list[x509.Certificate], authority: str) -> bool:
    """A compliance certificate counts for the list of this state authority (SB-0420 to SB-0425)."""
    statement = held.statements.get(authority)
    try:
        parsed = jws.parse(compact)
    except jws.JwsError:
        return False
    claims = parsed.claims
    # The statement is relied on once a tester is looked up in it (SB-0907), so not for a certificate that fails on its form first.
    if statement is not None:
        held.note(held.used_statements, (authority, statement["seq"]))
    tester = next((t for t in (statement or {}).get("testers", []) if t["id"] == claims.get("iss")), None)
    if tester is None:  # SB-0420
        return False
    # SB-0421
    if held.schemas.errors("common/jws-header.json", parsed.header) or parsed.header.get("typ") != COMPLIANCE_TYP:
        return False
    if held.schemas.errors("messages/compliance.json", claims):
        return False
    if not envelope.thumbprint_matches(parsed.header):
        return False
    result = held.check_cert(parsed.header["x5c"], claims["iss"], tester["ca"], None, anchors=held.anchors_for(claims["iss"]))
    if not result.ok or not jws.verify(parsed, result.path[0].public_key()):
        return False
    # SB-0422
    if claims["sub"] != check_in["iss"] or not _runs_through(signer_path, claims["ca"]):
        return False
    # SB-0423
    if held.time + LEEWAY < claims["nbf"] or held.time - LEEWAY > claims["exp"]:
        return False
    # SB-0424
    rl = _tester_list(held, claims["iss"])
    if rl is None or ("exp" in rl and held.time - LEEWAY > rl["exp"]):
        return False
    held.note(held.used_revocation_lists, (claims["iss"], rl["seq"]))
    if claims["jti"] in rl["jtis"]:
        return False
    # SB-0425
    return check_in["sb_ver"] in claims["versions"]


def _list_of(held: Held, listing: Listing) -> dict:
    """The list that names the client for this listing: the entity's client list, else the state's data-client list."""
    if listing.entity is not None:
        return held.latest_list("entity-clients", listing.entity)
    return held.latest_list("data-clients", listing.authority)


def _relied_on(held: Held, listings: list[Listing]) -> dict:
    statements = list(held.used_statements)  # only where a compliance certificate was checked (decision 0049, point 6)
    lists: list[tuple[str, int]] = []
    for ls in listings:
        dc = held.latest_list("data-clients", ls.authority)
        for found in (dc, _list_of(held, ls)):
            if found is not None and (found["iss"], found["seq"]) not in lists:
                lists.append((found["iss"], found["seq"]))
    return {
        "authority_statements": [{"issuer": i, "seq": n} for i, n in statements],
        "client_lists": [{"issuer": i, "seq": n} for i, n in lists],
        "revocation_lists": [{"issuer": i, "seq": n} for i, n in held.used_revocation_lists],
        "crls": [{"issuer": i, "number": n} for i, n in held.relied_crls(statements, lists, held.used_revocation_lists)],
    }


def _verdicts(held: Held, claims: dict, listings: list[Listing], level_ok: list[bool], signer_path) -> list[dict]:
    """For each list that names the client: first `blocked`, then the compliance certificate, then the level."""
    iss = claims["iss"]
    out = []
    for ls, passes_level in zip(listings, level_ok):
        policy = held.latest_list("data-clients", ls.authority).get("ois_policy")  # the state's, for an entity's list too (SB-0517)
        found = _list_of(held, ls)
        v = {"list": {"issuer": found["iss"], "seq": found["seq"]}, "authority": ls.authority, "verdict": "allow", "mark": False}
        if policy and iss in policy.get("blocked", []):
            v["verdict"] = "block"
        else:
            mode = policy.get("compliance") if policy else None
            valid = None
            if mode in ("required", "warn"):
                valid = any(_compliance_valid(held, c, claims, signer_path, ls.authority) for c in claims.get("credentials", []))
            if mode == "required" and not valid:
                v["verdict"] = "deny"
            elif not passes_level:
                v["verdict"] = "deny"
            elif mode == "warn" and not valid:
                v["mark"] = True
        out.append(v)
    return out


def _fault_reports(held: Held, claims: dict) -> list[dict]:
    """SB-0580, SB-0581: the endpoints-changed report owed for a check-in that names an endpoint not seen before."""
    earlier = [e for e in held.context.get("check_ins_held", []) if e["ois"] == claims["iss"]]
    if not earlier:
        return []
    seen = {e for entry in earlier for e in entry["endpoints"]}
    if not [e for e in claims["endpoints"] if e not in seen]:
        return []
    # The endpoint last used with success in any check-in held, else the first of the latest one (decision 0050, point 3).
    base = next((e["last_used"] for e in reversed(earlier) if e.get("last_used")), None) or earlier[-1]["endpoints"][0]
    return [{"code": "endpoints-changed", "to": base + FAULT_PATH, "endpoints": sorted(claims["endpoints"])}]


def compute_client_check_in(vector: dict, held: Held) -> dict:
    """A check-in received by a data client (SB-0550 to SB-0562, SB-0565, SB-0578 to SB-0581,
    SB-0401 to SB-0405, SB-0420 to SB-0432, SB-0926)."""
    ctx, time = held.context, held.time
    body = vector["input"]["body"]
    # Step 1
    if envelope.too_large(body):
        return _step("request-too-large", 413, 1)
    if ctx.get("address_over_limit"):
        return _step("rate-limited", 429, 1, retry_after=True)
    # Step 2
    found = _step2(held, body)
    if isinstance(found, dict):
        return found
    parsed, claims, check_out = found
    iss = claims["iss"]
    # Step 3: the certificate, at the minimum level of at least one list that names the client (SB-0558, SB-0137).
    # A check-out is judged on the certificate alone: no level, no list, no check-in held (decision 0055, point 28).
    listings = held.listings_of(ctx["client"])  # the lists that name the client, not the OIS
    x5c = parsed.header["x5c"]
    level_ok: list[bool] = []
    signer = None
    if check_out:
        if envelope.thumbprint_matches(parsed.header):
            result = held.check_cert(x5c, iss, None, None)
            signer = result if result.ok else None
    elif envelope.thumbprint_matches(parsed.header):
        for ls in listings:
            statement = held.statements.get(ls.authority)
            result = held.check_cert(x5c, iss, None, ls.min_level, policy_levels=statement.get("policy_levels") if statement else None)
            level_ok.append(result.ok)
            if result.ok and signer is None:
                signer = result
    if signer is None:
        # No anchors for the state the sender's ID names: refused unsigned as any bad certificate, and a local alert
        # names the assigner's code, unverified, so that the failure is not silent (decision 0055, point 17).
        code = held.unconfigured_assigner(iss)
        return _step("unauthenticated", 401, 3, **({"alert": {"code": code, "unverified": True}} if code else {}))
    # Step 4
    if not jws.verify(parsed, signer.path[0].public_key()):
        return _step("unauthenticated", 401, 4)
    # A check-out is checked for identity only (SB-0578, decision 0055, point 28)
    if check_out:
        return {"outcome": "accepted", "status": 200, "check_out": True,
                "receipt": {"lease_until": time, "operators": [], "versions": ctx["manifest"]},
                "allowed_by": [], "unauthorized": [], "fault_reports": []}
    # Step 5
    last = ctx.get("last_check_in", {}).get(iss)
    if last is not None and time - last < MIN_INTERVAL_S:
        return _step("rate-limited", 429, 5, retry_after=True, retry_after_s=max(1, MIN_INTERVAL_S - (time - last)))
    # Step 6
    # The level was judged per listing at step 3; the lists are judged here (SB-0431, SB-0432).
    verdicts = _verdicts(held, claims, listings, level_ok, signer.path)
    allowing = [v for v in verdicts if v["verdict"] == "allow"]
    if not allowing:
        every_list_blocks = all(v["verdict"] == "block" for v in verdicts)
        return _step("ois-blocked" if every_list_blocks else "ois-not-authorized", 403, 6, signed=True,
                     relied_on=_relied_on(held, listings))
    # Step 7: a version of `versions` the manifest holds and that is not past its sunset (decision 0052, point 2); the refusal is always signed.
    manifest = ctx["manifest"]
    acceptable = [m for m in manifest if not (m.get("sunset") is not None and m["sunset"] <= time)]
    if not any(envelope.supported(v, acceptable) for v in claims["versions"]):
        return _step("unsupported-version", 400, 7, signed=True, versions=manifest, relied_on=_relied_on(held, listings))
    return {
        "outcome": "accepted", "status": 200, "check_out": False,
        "receipt": {"lease_until": claims["lease_until"], "operators": sorted(o["id"] for o in claims["operators"]),
                    "operator_entries": [dict(o) for o in claims["operators"]], "versions": manifest},
        "allowed_by": [v["list"] for v in allowing],
        "unauthorized": sorted({v["authority"] for v in allowing if v["mark"]}),
        "fault_reports": _fault_reports(held, claims),
    }


# --- The OIS's side: the receipt -------------------------------------------------------------------------------


def _signed_error(held: Held, inp: dict, sent: dict) -> dict:
    """A signed error received in place of a receipt, checked as the receipt it stands in for: claims, signature and
    certificate, signer, audience, binding and time (decision 0049, points 4 and 5). One that fails is discarded and
    logged, and the request counts as unanswered: no fault report is owed about it. The OIS models no endpoint of the
    client's to check it against."""
    error = jws.parse(inp["response"]["body"])
    claims = error.claims
    unreported = {"outcome": "discarded"}
    if (not isinstance(claims, dict) or envelope.forbidden_header(error.header)
            or held.schemas.errors("common/jws-header.json", error.header) or held.schemas.errors("messages/problem.json", claims)):
        return unreported
    iss = claims["iss"]
    result = held.listing_result(error.header["x5c"], iss, held.listings_of(iss))
    if not envelope.thumbprint_matches(error.header) or result is None or not jws.verify(error, result.path[0].public_key()):
        return unreported
    sha = jws.b64url(hashlib.sha256(inp["request"].encode("ascii")).digest())
    bound, problem = claims["request"], claims["problem"]
    if (iss != sent["aud"] or claims["aud"] != sent["iss"] or bound["jti"] != sent["jti"] or bound["sha256"] != sha
            or envelope.skewed(claims["iat"], held.time) or not str(problem.get("type", "")).startswith(PROBLEM_PREFIX)):
        return unreported
    return {"outcome": "accepted", "code": problem["type"][len(PROBLEM_PREFIX):]}


def compute_ois_receipt(vector: dict, held: Held) -> dict:
    """A check-in receipt received by an OIS (SB-0566, SB-0567)."""
    inp = vector["input"]
    sent = jws.parse(inp["request"]).claims
    base = inp["answered_from"].removesuffix(CHECK_IN_PATH)

    def discarded(code: str) -> dict:
        if not inp["answered_from"].endswith(CHECK_IN_PATH):  # SB-0567: no report when the check-in address is not a check-in path
            return {"outcome": "discarded"}
        return {"outcome": "discarded", "fault_report": {"code": code, "to": base + FAULT_PATH}}

    try:
        typ = jws.parse(inp["response"]["body"]).header.get("typ")
    except jws.JwsError:
        typ = None
    if typ == PROBLEM_TYP:
        return _signed_error(held, inp, sent)
    try:
        raw = jws.parse(inp["response"]["body"])
    except jws.JwsError:
        return {"outcome": "discarded"}  # no jti to name
    # Not the message expected (decision 0055, points 2 and 23): the header, the claims against the receipt schema, and
    # a core major the OIS supports. Reported `malformed`, or only logged when the jti cannot be read (SB-0567, SB-0933).
    not_expected = (envelope.read(inp["response"]["body"], RECEIPT_TYP, held.schemas) is None
                    or not isinstance(raw.claims, dict) or bool(held.schemas.errors("messages/check-in-receipt.json", raw.claims))
                    or not envelope.core_supported(raw.claims.get("sb_ver"), held.context["supported_versions"]))
    if not_expected:
        jti = raw.claims.get("jti") if isinstance(raw.claims, dict) else None
        return discarded("malformed") if isinstance(jti, str) and not held.schemas.errors("common/uuid.json", jti) else {"outcome": "discarded"}
    receipt = raw
    claims = receipt.claims
    iss = claims.get("iss") if isinstance(claims.get("iss"), str) else ""
    # The signer's certificate by section 2: through a CA that a list naming the signer names (SB-0247), at that
    # listing's level (SB-0245), under the anchors of the state its ID names (SB-0566).
    # While a list names the client, through that list; once none does, under the anchors alone, at no level (SB-0566).
    listings = held.listings_of(iss)
    if listings:
        result = held.listing_result(receipt.header["x5c"], iss, listings)
    else:
        result = held.check_cert(receipt.header["x5c"], iss, None, None)
        result = result if result.ok else None
    if not envelope.thumbprint_matches(receipt.header) or result is None or not jws.verify(receipt, result.path[0].public_key()):
        return discarded("signature-invalid")
    if iss != sent["aud"]:
        return discarded("signer-mismatch")
    bound = claims.get("request")
    sha = jws.b64url(hashlib.sha256(inp["request"].encode("ascii")).digest())
    iat = claims.get("iat")
    # SB-0150: the receipt's own time is checked as a client checks an answer's (decision 0049, point 3).
    if (claims.get("aud") != sent["iss"] or not isinstance(bound, dict) or bound.get("jti") != sent["jti"]
            or bound.get("sha256") != sha or not isinstance(iat, int) or envelope.skewed(iat, held.time)):
        return discarded("request-mismatch")
    # Its content (decision 0055, point 23): the lease end of the check-in, and exactly the operators it named. A
    # check-out names none, and its receipt's lease end is its own iat (decision 0011).
    want_lease = iat if sent.get("check_out") is True else sent["lease_until"]
    whole = lambda entries: sorted(json.dumps(o, sort_keys=True) for o in entries)  # noqa: E731 - whole entries, in any order (SB-0564)
    named = whole(sent.get("operators", []))
    recorded = whole(claims.get("operators", []))
    if claims["lease_until"] != want_lease or recorded != named:
        return discarded("content-invalid")
    return {"outcome": "accepted"}


# --- The OIS's side: the plan ----------------------------------------------------------------------------------


def _highest_common(manifest: list[dict], supported: list[dict]) -> dict | None:
    """SB-1321: the highest entry of the client's manifest that the OIS supports."""
    best, best_key = None, None
    for m in manifest:
        # A message is written in a version the OIS names among those it supports (SB-1310), not in any minor of a major it accepts.
        if not envelope.supported(m, supported) or m["core"] not in {v["core"] for v in supported}:
            continue
        key = tuple(int(x) for x in m["core"].split("."))
        if best_key is None or key > best_key:
            best, best_key = m, key
    if best is None:
        return None
    version = {"core": best["core"]}
    if "profiles" in best:
        version["profiles"] = best["profiles"]
    return version


def compute_ois_plan(vector: dict, held: Held) -> dict:
    """The check-ins an OIS owes, from its lists, maps and fleet (SB-0540, SB-0544, SB-0574, SB-0577, SB-1321)."""
    ctx = held.context
    answered_for = {o["id"] for o in held.fleet["operators"]}
    flights = [v for v in (payloads.read_fleet_flight(f) for f in held.fleet["flights"]) if v is not None]
    # A cooperative zone, current or superseded, keeps its OIS checked in until its end time (decision 0055, point 10).
    areas_ = [a for a in (payloads.read_cooperative_zone(e["zone"]) for e in held.fleet["cooperative_zones"]) if held.time <= a.time_end]
    clients: dict[str, dict] = {}
    for state in held.states:
        for authority in state.authorities:
            statement = held.statements.get(authority)
            dc = held.latest_list("data-clients", authority)
            pins = held.counting_pins(statement) if statement else []
            if dc is None or not pins or pins[0] not in held.boundary_maps:
                continue
            bmap = areas.BoundaryMap(held.boundary_maps[pins[0]])  # the current version of the statement (SB-0537)
            entries = list(dc["clients"])
            for ent in dc.get("entities", []):
                ec = held.latest_list("entity-clients", ent["id"]) if "client_list" in ent else None
                entries += (ec or {}).get("clients", [])
            compliance = (dc.get("ois_policy") or {}).get("compliance") in ("required", "warn")
            for entry in entries:
                rec = clients.setdefault(entry["id"], {"addresses": set(), "shapes": [], "compliance": False, "versions": entry["versions"]})
                rec["addresses"].add(entry["check_in"])
                rec["compliance"] = rec["compliance"] or compliance
                for region in entry["regions"]:
                    if bmap.state_of(region) == state.code:  # SB-0537
                        rec["shapes"].extend(bmap.shapes(region))
    check_ins, owed = [], set()
    for client, rec in clients.items():
        operators = {v.operator_id for v in flights if v.operator_id in answered_for
                     and any(geometry.contains(s, (v.lat, v.lng)) for s in rec["shapes"])}
        operators |= {a.operator_id for a in areas_ if a.operator_id in answered_for
                      and any(geometry.polygons_meet(a.outline, s) for s in rec["shapes"])}
        if not operators:
            continue
        owed.add(client)
        check_ins.append({"client": client, "addresses": sorted(rec["addresses"]), "operators": sorted(operators),
                          "compliance": rec["compliance"],
                          "version": _highest_common(rec["versions"], ctx["supported_versions"])})
    return {"outcome": "plan", "check_ins": check_ins,
            "check_outs": sorted(c for c in ctx.get("checked_in", []) if c not in owed)}
