"""The authorization suite (TV-AUTH): the verifier agrees with every vector, and each vector is shown to detect a fault.

A mutant of `ois.py` is built in memory from its source with one change, and run on a vector in place of the real
`compute_ois`; the vector must then disagree. No file is edited, so no stale bytecode can hide a red.

`test_order_pairs` swaps the two checks of each pair of SB-0340 in a mutant (the later check moved before the
earlier one), and every order case must turn red: changing an expected value cannot give this proof.
"""
from __future__ import annotations

import json
import sys
import types
from pathlib import Path

import pytest

from conftest import REPO
from protocol_helpers import VREL
from sbtools.verifier import held as _held, ois
from sbtools.verifier.compare import compare

SUITE = REPO / VREL / "suites" / "auth"

# The checks of ois.examine, as blocks of its source, in the order of section 3's second figure.
F = '''    if held.schemas.errors("common/jws-header.json", parsed.header) or parsed.header.get("typ") != AUTH_TYP:
        return a.fail("malformed")
'''
# Decision 0055, point 3: an sb_ver that fails its schema is read after the header and before the unknown claim.
V0 = '''    # Decision 0055, point 3: an sb_ver that fails its schema first, then an unknown claim, then the purpose, then the rest.
    if "sb_ver" in claims and held.schemas.errors("common/sb-ver.json", claims["sb_ver"]):
        return a.fail("malformed")
'''
K = '''    known = held.schemas.files["messages/authorization.json"]["properties"]
    unknown = sorted(k for k in claims if k not in known)
    # Decision 0060: `airspace` names regions and polygons only, so `airspace.boundary_map` is a claim the schema does not name.
    if not unknown and isinstance(claims.get("airspace"), dict):
        members = known["airspace"]["properties"]
        unknown = sorted("airspace." + k for k in claims["airspace"] if k not in members)
    if unknown:
        return a.fail("unknown-claim", claim=unknown[0], sb_ver=claims.get("sb_ver"))
'''
# The airspace clause of K alone (decision 0060): an authorization that carries `airspace.boundary_map` is then left to the schema.
K_AIRSPACE = '''    if not unknown and isinstance(claims.get("airspace"), dict):
        members = known["airspace"]["properties"]
        unknown = sorted("airspace." + k for k in claims["airspace"] if k not in members)
'''
P = '''    if claims.get("purpose") != "state-bridge":  # decision 0048, point 4: no purpose is another purpose
        return a.fail("wrong-purpose")
'''
S = '''    if held.schemas.errors("messages/authorization.json", claims) or _invalid_polygon(claims):
        return a.fail("malformed")
'''
T = '''    a.kind = "delegation" if "parent" in claims else "credential"
    if a.kind == "credential":
        a.authority = held.statements.get(claims["iss"])
        if a.authority is None:
            return a.fail("issuer-not-trusted")
        held.note(held.used_statements, (claims["iss"], a.authority["seq"]))
'''
C_FAIL = '''        return a.fail(cert_sub_reason(cert_result.reason))
'''
G = '''    leaf = cert_result.path[0]
    a.cert = leaf
    if parsed.header["x5t#S256"] != jws.thumbprint(leaf.public_bytes(serialization.Encoding.DER)):
        return a.fail("signature-invalid")
    if not jws.verify(parsed, leaf.public_key()):
        return a.fail("signature-invalid")
    # SB-1025: the signature and the signer's certificate verify: the time of the first verification is recorded, whatever
    # becomes of the other checks and of the chain, and kept until the authorization expires (so not for an expired one).
    if a.jti and isinstance(claims.get("exp"), int) and held.time - LEEWAY <= claims["exp"]:
        held.record_verified(a.jti, compact)
'''
D = '''    time = held.time
    if time + LEEWAY < claims["nbf"]:
        return a.fail("not-yet-valid")
    if time - LEEWAY > claims["exp"]:
        return a.fail("expired")
'''
V = '''    if claims["nbf"] < leaf.not_valid_before_utc.timestamp() or claims["exp"] > leaf.not_valid_after_utc.timestamp():
        return a.fail("outlives-signer")
'''
M = '''    # Decision 0060: an authorization names no version. A credential counts only when its authority's statement pins some
    # version at a hash this receiver configured (SB-0668, SB-0536); a delegation under one that does not has no valid parent.
    if a.authority and not held.counting_pins(a.authority):
        return a.fail("boundary-map-unknown")
'''
# Verify the signature with the key of x5c[0], before the certificate check (and, in SIGN_FIRST, before everything).
SIGN_AT = '''    import base64 as _b64
    from cryptography import x509 as _x509
    if not jws.verify(parsed, _x509.load_der_x509_certificate(_b64.b64decode(parsed.header["x5c"][0])).public_key()):
        return a.fail("signature-invalid")
'''
# The revocation check of credentials in check_chains, and the wrong-subject and listing steps after it.
REVOKED_LOOP = '''    for a in credentials:
        if a.valid:
            reason = _revoked_by(held, a.claims["iss"], a.claims)
            if reason:
                a.fail(reason)
'''
LAST = "    # Last: the chain's state must list"
CHAINS = "    chains: list[list[Auth]] = []\n"
CANDIDATES = "        candidates = [c for c in credentials"


def swap(first: str, second: str) -> tuple[str, str]:
    """The pair of replacements that puts `second` before `first` where they stand next to each other."""
    return first + second, second + first


def vec(n: int) -> dict:
    return json.loads((SUITE / f"TV-AUTH-{n:03d}.json").read_text(encoding="utf-8"))


def mutant(*pairs: tuple[str, str]):
    """ois.py with each (old, new) replacement made once, compiled and run in memory under a name of its own."""
    path = Path(ois.__file__)
    source = path.read_text(encoding="utf-8")
    for old, new in pairs:
        assert source.count(old) == 1, f"{old!r} is not exactly once in {path.name}"
        source = source.replace(old, new)
    name = ois.__name__ + "_auth_mutant"
    ns = types.ModuleType(name)
    ns.__dict__.update(__file__=str(path), __package__=ois.__package__)
    sys.modules[name] = ns
    try:
        exec(compile(source, str(path), "exec"), ns.__dict__)
    finally:
        del sys.modules[name]
    return ns


def differences(n: int, compute=ois.compute_ois) -> list[str]:
    v = vec(n)
    return compare(v["expected"], compute(v, _held.load(v, REPO)))


# case number -> (the mutation that moves the later check before the earlier one, the pair it swaps)
ORDER_PAIRS = {
    3: ("F before G", [(F, SIGN_AT + F)]),
    12: ("K before F", [(F + V0 + K, K + F + V0)]),
    13: ("P before K", [swap(K, P)]),
    30: ("K before the sb_ver", [swap(V0, K)]),
    14: ("S before P", [swap(P, S)]),
    15: ("T before S", [swap(S, T)]),
    16: ("C before S", [(S + T, T), (C_FAIL, C_FAIL + S)]),
    17: ("G before C", [("    a.x5c = x5c\n", "    a.x5c = x5c\n" + SIGN_AT)]),
    18: ("D before G", [swap(G, D)]),
    19: ("V before D", [swap(D, V)]),
    20: ("M before V", [swap(V, M)]),
    21: ("R before M", [(M, ""), (REVOKED_LOOP, REVOKED_LOOP.replace(
        "                a.fail(reason)\n",
        "                a.fail(reason)\n"
        "            elif not held.counting_pins(a.authority):\n"
        "                a.fail(\"boundary-map-unknown\")\n"))]),
    23: ("W before R", [(REVOKED_LOOP, ""), (LAST, REVOKED_LOOP + LAST)]),
    24: ("W before Q", [(CANDIDATES, '        if d.claims["sub"] != iss:\n            d.fail("wrong-subject")\n            continue\n' + CANDIDATES)]),
    25: ("N before W", [(CHAINS, '    for a in auths:\n        if a.valid and a.kind == "credential" and not chain_listed(held, iss, x5c, a.claims["iss"]):\n'
                         '            a.fail("client-not-listed")\n' + CHAINS)]),
}


@pytest.mark.parametrize("n", sorted(ORDER_PAIRS), ids=lambda n: f"TV-AUTH-{n:03d}")
def test_order_pairs(n):
    """The real verifier agrees with the order case; with its two checks swapped, the case turns red.

    Mutation: the later check of the pair moved before the earlier one in `ois.examine` or `ois.check_chains`
    (the table ORDER_PAIRS), and the vector must disagree. Case 3 is the pair of SB-0340's form and signature;
    case 17 verifies the signature with the key of x5c[0] before `held.check_cert`."""
    assert differences(n) == []
    name, pairs = ORDER_PAIRS[n]
    assert differences(n, mutant(*pairs).compute_ois) != [], f"TV-AUTH-{n:03d} still agrees with {name}"


# case number -> (what the mutation does, its replacements): each single-check case detects the fault
SINGLE_CHECKS = {
    1: ("a text that is not a JWS gets signature-invalid", [('    except jws.JwsError:\n        return a.fail("malformed")\n',
                                                              '    except jws.JwsError:\n        return a.fail("signature-invalid")\n')]),
    2: ("typ is not checked", [(' or parsed.header.get("typ") != AUTH_TYP:', ':')]),
    3: ("alg is not checked", [('    if held.schemas.errors("common/jws-header.json", parsed.header) or parsed.header.get("typ") != AUTH_TYP:',
                                '    if parsed.header.get("typ") != AUTH_TYP:')]),
    4: ("the claims are not checked against the schema", [(S, "")]),
    5: ("unknown claims are not looked for", [(K, "")]),
    6: ("the purpose is not looked at", [(P, "")]),
    7: ("the signature is not verified", [("    if not jws.verify(parsed, leaf.public_key()):", "    if False:")]),
    8: ("a revoked signer gives signature-invalid", [(C_FAIL, '        return a.fail("signature-invalid")\n')]),
    9: ("an authority’s path is not held to its state’s CAs", [('claims["iss"], state.cas, None', 'claims["iss"], None, None')]),
    10: ("an sb_ver other than core 0.0 is refused", [(S, S + '    if claims["sb_ver"].get("core") != "0.0":\n        return a.fail("malformed")\n')]),
    11: ("only the certificate of serial 201 counts for an authority", [(
        '    if not cert_result.ok:\n        return a.fail(cert_sub_reason',
        '    if not cert_result.ok or (a.authority is not None and cert_result.path[0].serial_number != 201):\n        return a.fail(cert_sub_reason')]),
    26: ("a credential with no purpose is left to the schema", [(P, P.replace('if claims.get("purpose") != "state-bridge":', 'if "purpose" in claims and claims.get("purpose") != "state-bridge":'))]),
    27: ("the sb_ver is not judged by its schema", [(V0, ""), (S, "")]),
    28: ("the sb_ver is read after the purpose", [(V0, "")]),
    22: ("a delegation that carries airspace.boundary_map is left to the schema", [(K_AIRSPACE, "")]),
    31: ("a credential that carries airspace.boundary_map is left to the schema", [(K_AIRSPACE, "")]),
    34: ("the polygon of an authorization is tested before its unknown claims", [(K, '    if _invalid_polygon(claims):\n        return a.fail("malformed")\n' + K)]),
    32: ("the polygon of an authorization is not tested", [("or _invalid_polygon(claims)", "")]),
    33: ("the polygon of an authorization is not tested", [("or _invalid_polygon(claims)", "")]),
    29: ("a delegation to another client than the issuer is taken into a chain", [('        if d.valid and d.claims["sub"] == iss:\n', '        if d.valid:\n')]),
}


@pytest.mark.parametrize("n", sorted(SINGLE_CHECKS), ids=lambda n: f"TV-AUTH-{n:03d}")
def test_single_checks_detect_a_fault(n):
    """The real verifier agrees with the case; with the one check it exercises faulty, the case turns red.

    Mutation: the fault named in SINGLE_CHECKS, made in `ois.examine`."""
    assert differences(n) == []
    what, pairs = SINGLE_CHECKS[n]
    assert differences(n, mutant(*pairs).compute_ois) != [], f"TV-AUTH-{n:03d} still agrees when {what}"


def test_every_vector_of_the_suite_is_proved():
    """Every vector of the suite is in one of the two tables, so none is left without a proof of its own."""
    numbers = {int(p.stem.rsplit("-", 1)[1]) for p in SUITE.glob("TV-AUTH-*.json")}
    assert numbers - set(ORDER_PAIRS) - set(SINGLE_CHECKS) == set()
