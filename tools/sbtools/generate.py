"""Regenerate the PKI, fixtures, examples, test vectors and manifest from the hand-written inputs.

    python -m sbtools.generate [--all] [--root ROOT] [--out ROOT]

Inputs, never edited: the test world (fixtures/world.json in the vectors folder), each suite's cases.json
(suites/<suite>/ in the vectors folder) and spec/examples/recipes.json. Regenerating reproduces every byte. Everything generated is TEST-ONLY.

A signed input a case builds (a request, a response, a derived authorization, list or compliance certificate) takes these modifiers, in
this order: `set` and `delete` (dotted paths into the claims), `header` (members set in the header), `duplicate`, `tamper`.
`duplicate` is {"in": "claims" | "header", "path": "<dotted path of the member>", "value": <JSON>}: the member at `path` appears twice
in its JSON object, its own value first, then `value`, and the signature is over the bytes that carry the duplicate (SB-5102), so only
the rule against a member name twice can refuse the input. A flight of a fleet may say `"position": false` (the OIS holds no position),
`"aircraft": false` (its identification has the operator part only) or `"identification": false` (it has none).
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

from . import geometry, jws, payloads, pki as pkimod
from .ids import det_uuid
from .paths import repo_root, vectors_dir
from .world import Context, load_world, resolve

VECTORS = vectors_dir(Path(".")).as_posix()  # the vectors folder, relative to the repository root (decision 0046)
PKI_DIR = f"{VECTORS}/pki"
FIX_DIR = f"{VECTORS}/fixtures"
SUITE_DIR = f"{VECTORS}/suites"
EXAMPLES_DIR = "spec/examples"
MANIFEST = f"{VECTORS}/manifest.json"
GENERATED_TREES = (
    PKI_DIR, f"{FIX_DIR}/boundary-maps", f"{FIX_DIR}/authorizations", f"{FIX_DIR}/lists", f"{FIX_DIR}/compliance",
    f"{FIX_DIR}/fleets", f"{FIX_DIR}/derived",
)
WRITABLE = (f"{VECTORS}/", f"{EXAMPLES_DIR}/")  # generate() writes nowhere else
TYP_OF_AUTH = "sb-authorization+jwt"
TYP_OF_LIST = "sb-list+jwt"
TYP_OF_COMPLIANCE = "sb-compliance+jwt"

# The suites, in build order: folder name to ID prefix.
SUITES: dict[str, str] = {
    "aq": "TV-AQ", "auth": "TV-AUTH", "ci": "TV-CI", "env": "TV-ENV", "err": "TV-ERR", "id": "TV-ID",
    "list": "TV-LIST", "pki": "TV-PKI", "ver": "TV-VER",
}


@dataclass(frozen=True)
class Kind:
    """What a vector's input is, by the `kind` of its case (the roles that can receive it, the typ of the message it
    carries, the typ of the response it comes with, and the path it is posted to)."""
    roles: tuple[str, ...]
    request_typ: str | None
    response_typ: str | None
    http_path: str | None


KINDS: dict[str, Kind] = {
    "area-query": Kind(("ois",), "sb-area-query+jwt", None, "/statebridge/v0/area-queries"),
    "area-answer": Kind(("client",), "sb-area-query+jwt", "sb-area-response+jwt", None),
    "id-query": Kind(("ois",), "sb-id-query+jwt", None, "/statebridge/v0/identification-queries"),
    "id-answer": Kind(("client",), "sb-id-query+jwt", "sb-id-response+jwt", None),
    "check-in": Kind(("client",), "sb-check-in+jwt", None, "/statebridge/v0/check-ins"),
    "receipt": Kind(("ois",), "sb-check-in+jwt", "sb-check-in-receipt+jwt", None),
    "check-in-plan": Kind(("ois",), None, None, None),
    "list": Kind(("ois", "client"), "sb-list+jwt", None, None),
    "boundary-map": Kind(("ois", "client"), None, None, None),
    "fault-report": Kind(("ois", "client"), "sb-fault-report+jwt", None, "/statebridge/v0/fault-reports"),
}
RESPONSE_TYPS = {k.response_typ for k in KINDS.values() if k.response_typ}


def dump(obj: object) -> bytes:
    """JSON files on disk: two-space indent, UTF-8, a final newline."""
    return (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def _poly(vertices) -> dict:
    return payloads.polygon([(round(float(a), 7), round(float(b), 7)) for a, b in vertices])


def boundary_map(world: dict, spec: dict) -> dict:
    regions = []
    for code in spec["regions"]:
        r = world["regions"][code]
        (lat0, lat1), (lng0, lng1) = r["lat"], r["lng"]
        square = [(lat0, lng0), (lat0, lng1), (lat1, lng1), (lat1, lng0)]
        regions.append({
            "region": code, "state": r["state"], "shape": [_poly(square)],
        })
    return {"version": spec["version"], "regions": regions}


def grid_flights(grid: dict) -> list[dict]:
    flights = []
    for i in range(grid["count"]):
        flights.append({
            "name": f"G{i + 1:04d}", "operator": grid["operator"],
            "lat": round(grid["lat0"] + grid["step"] * (i // grid["per_row"]), 7),
            "lng": round(grid["lng0"] + grid["step"] * (i % grid["per_row"]), 7),
            "alt": grid["alt"], "pressure_altitude": grid["pressure_altitude"],
            "measured": grid["measured"], "freshness_s": grid["freshness_s"], "extrapolated": False,
        })
    return flights


def world_flights(fleet: dict) -> list[dict]:
    return list(fleet["flights"]) + (grid_flights(fleet["grid"]) if "grid" in fleet else [])


def fleet_file(fleet: dict) -> dict:
    return {
        "operators": fleet["operators"],
        "flights": [payloads.fleet_flight(f) for f in world_flights(fleet)],
        "cooperative_zones": [{"name": a["name"], "zone": payloads.cooperative_zone(a)} for a in fleet["cooperative_zones"]],
    }


def _child(obj, part: str):
    """One step of a dotted path: a segment that is a decimal integer indexes a list."""
    return obj[int(part)] if isinstance(obj, list) else obj[part]


def _set_path(obj, path: str, value) -> None:
    parts = path.split(".")
    for p in parts[:-1]:
        obj = _child(obj, p)
    if isinstance(obj, list):
        obj[int(parts[-1])] = value
    else:
        obj[parts[-1]] = value


def _delete_path(obj, path: str) -> None:
    parts = path.split(".")
    for p in parts[:-1]:
        obj = _child(obj, p)
    del obj[int(parts[-1]) if isinstance(obj, list) else parts[-1]]


def tamper(compact: str, how: str) -> str:
    if how != "flip-signature":
        raise ValueError(f"unknown tamper {how!r}")
    head, sig = compact.rsplit(".", 1)
    i = len(sig) // 2
    return head + "." + sig[:i] + ("B" if sig[i] == "A" else "A") + sig[i + 1:]


def _jws_text(compact: str) -> bytes:
    return (compact + "\n").encode("ascii")


class Builder:
    def __init__(self, root: Path):
        self.root = root
        self.world = load_world(root)
        self.out: dict[str, bytes] = {}
        self.pki = pkimod.build(self.world["pki"])
        self.subjects = {n: self.pki.subject(n) for n in self.pki.identities}
        self.boundary_sha: dict[str, str] = {}
        self.auth_jti: dict[str, str] = {}
        self.auth_jws: dict[str, str] = {}
        self.fixture_claims: dict[str, tuple[str, dict, str]] = {}  # name -> (typ, claims, jws)
        self.fixture_signer: dict[str, str] = {}  # name -> the world's signer of that fixture
        self.base_fleet = self.world["fleets"]["base"]
        # What the suite being built has derived (build_derived); emptied when the suite is done.
        self.derived_jws: dict[str, str] = {}  # name -> compact text, raw ones included
        self.derived_paths: dict[str, dict[str, str]] = {"derived": {}, "fleet": {}, "map": {}}  # relative to the vectors folder
        self.derived_names: dict[str, set[str]] = {"auth": set(), "sha": set()}

    def ctx(self, **kw) -> Context:
        ids = self.pki.identities
        paths = {
            "list": {n: f"fixtures/lists/{n}.jws" for n in self.world.get("lists", {})},
            "auth": {n: f"fixtures/authorizations/{n}.jws" for n in self.world.get("authorizations", {})},
            "compliance": {n: f"fixtures/compliance/{n}.jws" for n in self.world.get("compliance", {})},
            "fleet": {n: f"fixtures/fleets/{n}.json" for n in self.world["fleets"]},
            "map": {m["version"]: f"fixtures/boundary-maps/{m['version']}.json" for m in self.world["boundary_maps"]},
            "cert": {n: f"pki/{pkimod.cert_file(n)}" for n in ids},
            "crl": {n: f"pki/{pkimod.crl_file(n)}" for n in self.pki.crls},
            "derived": {},
        }
        for kind, found in self.derived_paths.items():
            paths[kind].update(found)
        return Context(
            time=self.world["time"], subjects=self.subjects, boundary_sha=self.boundary_sha,
            auth_jti=self.auth_jti, auth_jws=self.auth_jws, base_fleet=self.base_fleet,
            x5c={n: list(i.x5c) for n, i in ids.items()}, x5t={n: i.thumbprint for n, i in ids.items()},
            paths=paths, **kw)

    # 1 to 4
    def build_pki(self) -> None:
        for name, data in self.pki.files().items():
            self.out[f"{PKI_DIR}/{name}"] = data

    def build_boundary_maps(self) -> None:
        for spec in self.world["boundary_maps"]:
            data = dump(boundary_map(self.world, spec))
            self.out[f"{FIX_DIR}/boundary-maps/{spec['version']}.json"] = data
            self.boundary_sha[spec["version"]] = jws.b64url(hashlib.sha256(data).digest())

    def build_signed_fixtures(self) -> None:
        groups = (("authorizations", "authorizations", TYP_OF_AUTH), ("lists", "lists", TYP_OF_LIST),
                  ("compliance", "compliance", TYP_OF_COMPLIANCE))
        for group, folder, typ in groups:
            for name, spec in self.world.get(group, {}).items():
                claims = resolve(copy.deepcopy(spec["claims"]), self.ctx())
                compact = self.pki.sign(spec["signer"], typ, claims)
                self.out[f"{FIX_DIR}/{folder}/{name}.claims.json"] = dump(claims)
                self.out[f"{FIX_DIR}/{folder}/{name}.jws"] = _jws_text(compact)
                self.fixture_claims[name] = (typ, claims, compact)
                self.fixture_signer[name] = spec["signer"]
                if group in ("authorizations", "compliance"):  # $jws: and $jti: name either kind
                    self.auth_jti[name] = claims["jti"]
                    self.auth_jws[name] = compact

    def build_fleets(self) -> None:
        for name, fleet in self.world["fleets"].items():
            self.out[f"{FIX_DIR}/fleets/{name}.json"] = dump(fleet_file(fleet))

    # 5
    def build_examples(self) -> None:
        recipes = json.loads((self.root / EXAMPLES_DIR / "recipes.json").read_text(encoding="utf-8"))
        built: dict[str, tuple[dict, str]] = {}
        for ex in recipes["examples"]:
            name = ex["name"]
            if "unsigned" in ex:
                body = resolve(copy.deepcopy(ex["body"]), self.ctx())
                self.out[f"{EXAMPLES_DIR}/{ex['unsigned']}/{name}.json"] = dump(body)
                continue
            folder = ex["typ"].removesuffix("+jwt")
            if "fixture" in ex:
                _, claims, compact = self.fixture_claims[ex["fixture"]]
            else:
                kw = {}
                if "answers" in ex:
                    req_claims, req_jws = built[ex["answers"]]
                    kw = {"request_jti": req_claims["jti"], "request_jws": req_jws}
                claims = resolve(copy.deepcopy(ex["claims"]), self.ctx(**kw))
                compact = self.pki.sign(ex["signer"], ex["typ"], claims)
            built[name] = (claims, compact)
            self.out[f"{EXAMPLES_DIR}/{folder}/{name}.claims.json"] = dump(claims)
            self.out[f"{EXAMPLES_DIR}/{folder}/{name}.jws"] = _jws_text(compact)

    # 6
    def _world_names(self) -> set[str]:
        """Every name a derived object may not take: a world fixture, an identity or a boundary-map version."""
        w = self.world
        names = {n for group in ("authorizations", "lists", "compliance", "fleets") for n in w.get(group, {})}
        return names | set(self.pki.identities) | {m["version"] for m in w["boundary_maps"]}

    def _file_path(self, table: str, name: str, what: str) -> str:
        """The path, relative to the vectors folder, of a file named in a context: the suite's own first, then the world's."""
        found = self.derived_paths[table].get(name) or self.ctx().paths[{"derived": "list"}.get(table, table)].get(name)
        if found is None:
            raise ValueError(f"unknown {what} {name!r}")
        return found

    def _context_paths(self, context: dict) -> dict:
        """Every path in a vector's context, relative to the vectors folder."""
        out = {}
        for key, value in context.items():
            if key == "trust_anchors":
                out[key] = [f"pki/{pkimod.cert_file(n)}" for n in value]
            elif key == "lists":
                out[key] = [self._file_path("derived", n, "list") for n in value]
            elif key == "states":
                out[key] = [
                    {
                        "code": unit["code"],
                        "authorities": unit["authorities"],
                        "statements": [self._file_path("derived", n, "statement") for n in unit["statements"]],
                        "anchors": [f"pki/{pkimod.cert_file(n)}" for n in unit["anchors"]],
                        "cas": unit["cas"],
                    }
                    for unit in value
                ]
            elif key == "crls":
                out[key] = [f"pki/{pkimod.crl_file(n)}" for n in value]
            elif key == "boundary_maps":
                pairs = {v: v for v in value} if isinstance(value, list) else dict(value)
                out[key] = {v: self._file_path("map", n if isinstance(value, dict) else v, "boundary map") for v, n in pairs.items()}
            elif key == "fleet":
                out[key] = self._file_path("fleet", value, "fleet")
            else:
                out[key] = value
        return out

    # Derived objects of a suite
    def _modify_and_sign(self, spec: dict, claims: dict, signer: str | None, typ: str | None, ctx: Context) -> tuple[dict, str]:
        """The modifiers of a signed input, in their order: set, delete, resolve, sign (with header, and with duplicate), tamper.

        `duplicate` ({"in": "claims" | "header", "path": "<dotted path of the member>", "value": <JSON>}) makes the member at
        `path` appear twice in its JSON object, its own value first, then `value`; the signature is over the bytes that carry
        the duplicate, so only SB-5102 can refuse it (a list index in a path is a decimal integer)."""
        claims = copy.deepcopy(claims)
        for path, value in spec.get("set", {}).items():
            _set_path(claims, path, value)
        for path in spec.get("delete", []):
            _delete_path(claims, path)
        claims = resolve(claims, ctx)
        signer = spec.get("signer", signer)
        typ = spec.get("typ", typ)
        if signer is None or typ is None:
            raise ValueError(f"a signed input needs a signer and a typ: {sorted(spec)}")
        header = resolve(copy.deepcopy(spec["header"]), ctx) if "header" in spec else None
        if "duplicate" in spec:
            compact = self.pki.sign_with_duplicate(signer, typ, claims, header, resolve(copy.deepcopy(spec["duplicate"]), ctx))
        else:
            compact = self.pki.sign(signer, typ, claims, header)
        if "tamper" in spec:
            compact = tamper(compact, spec["tamper"])
        return claims, compact

    def _fixture_jws(self, name: str) -> str:
        if name in self.derived_jws:
            return self.derived_jws[name]
        if name in self.fixture_claims:
            return self.fixture_claims[name][2]
        raise ValueError(f"unknown fixture {name!r}")

    def signed(self, spec: dict, suite: dict, default_typ: str, ctx: Context) -> str:
        """The compact text of a signed input (a request or a response) given by a case."""
        if "raw" in spec:
            raw = spec["raw"]
            return resolve(raw, ctx) if isinstance(raw, dict) else raw
        if "fixture" in spec:
            return self._fixture_jws(spec["fixture"])
        if "base" in spec:
            table = "responses" if default_typ in RESPONSE_TYPS else "requests"
            if spec["base"] not in suite.get(table, {}):
                raise ValueError(f"unknown base {spec['base']!r} in {table} of suite {suite.get('suite')!r}")
            base = suite[table][spec["base"]]
            claims, signer = base["claims"], base["signer"]
        else:
            claims, signer = spec["claims"], spec.get("signer")
        return self._modify_and_sign(spec, claims, signer, default_typ, ctx)[1]

    def build_derived(self, suite_name: str, suite: dict) -> None:
        """The suite's own signed objects, fleets and boundary maps, written under fixtures/derived/<suite>/."""
        taken = self._world_names()
        folder = f"{FIX_DIR}/derived/{suite_name}"
        rel = f"fixtures/derived/{suite_name}"
        for group in ("derived", "fleets", "boundary_maps"):
            for name in suite.get(group, {}):
                if name in taken:
                    raise ValueError(f"suite {suite_name!r}: the derived name {name!r} is that of a world fixture")
        # Fleets and boundary maps first: a derived statement may pin a suite map, by $sha256:boundary-map: or $path:map:.
        for name, fleet in suite.get("fleets", {}).items():
            self.out[f"{folder}/{name}.fleet.json"] = dump(fleet_file(fleet))
            self.derived_paths["fleet"][name] = f"{rel}/{name}.fleet.json"
        for name, spec in suite.get("boundary_maps", {}).items():
            data = dump(spec["file"] if "file" in spec else boundary_map(self.world, spec))
            self.out[f"{folder}/{name}.map.json"] = data
            self.derived_paths["map"][name] = f"{rel}/{name}.map.json"
            self.boundary_sha[name] = jws.b64url(hashlib.sha256(data).digest())
            self.derived_names["sha"].add(name)
        for name, spec in suite.get("derived", {}).items():
            if "raw" in spec:
                raw = spec["raw"]
                self.derived_jws[name] = self.auth_jws[name] = resolve(raw, self.ctx()) if isinstance(raw, dict) else raw
                self.derived_names["auth"].add(name)
                continue
            if "from" in spec:
                src = spec["from"]
                if src not in self.fixture_claims or src in self.derived_jws:
                    raise ValueError(f"derived {name!r}: {src!r} is not a world authorization, list or compliance certificate")
                typ, claims, _ = self.fixture_claims[src]
                signer = self.fixture_signer[src]
            else:
                if "typ" not in spec or "signer" not in spec or "claims" not in spec:
                    raise ValueError(f"derived {name!r}: without `from` it needs `signer`, `typ` and `claims`")
                typ, claims, signer = spec["typ"], spec["claims"], spec["signer"]
            claims, compact = self._modify_and_sign(spec, claims, signer, typ, self.ctx())
            self.out[f"{folder}/{name}.claims.json"] = dump(claims)
            self.out[f"{folder}/{name}.jws"] = _jws_text(compact)
            self.derived_jws[name] = self.auth_jws[name] = compact
            self.derived_names["auth"].add(name)
            if isinstance(claims.get("jti"), str):
                self.auth_jti[name] = claims["jti"]
            self.derived_paths["derived"][name] = f"{rel}/{name}.jws"

    def _end_suite(self) -> None:
        """Take a suite's registrations away, so that no suite sees another's."""
        for name in self.derived_names["auth"]:
            self.auth_jws.pop(name, None)
            self.auth_jti.pop(name, None)
        for name in self.derived_names["sha"]:
            self.boundary_sha.pop(name, None)
        self.derived_names = {"auth": set(), "sha": set()}
        self.derived_jws.clear()
        for found in self.derived_paths.values():
            found.clear()

    def build_vectors(self) -> None:
        suites_root = self.root / SUITE_DIR
        folders = sorted(p.name for p in suites_root.iterdir() if p.is_dir()) if suites_root.is_dir() else []
        for folder in folders:
            if folder not in SUITES:
                raise ValueError(f"suites/{folder} is not a suite of SUITES: {', '.join(SUITES)}")
        built, manifest = {}, []
        for name, prefix in SUITES.items():
            cases_path = suites_root / name / "cases.json"
            if not cases_path.is_file():
                continue
            data = json.loads(cases_path.read_text(encoding="utf-8"))
            if data.get("suite") != name or data.get("prefix") != prefix:
                raise ValueError(f"suites/{name}/cases.json: suite and prefix must be {name!r} and {prefix!r}")
            built[name] = {"prefix": prefix}
            pattern = re.compile(rf"{re.escape(prefix)}-\d{{3}}")
            seen: set[str] = set()
            self.build_derived(name, data)
            try:
                for case in data["cases"]:
                    if not pattern.fullmatch(case["id"]) or case["id"] in seen:
                        raise ValueError(f"suites/{name}: the case ID {case['id']!r} is repeated or does not match {prefix}-nnn")
                    seen.add(case["id"])
                    vector = self.vector(data, case)
                    path = f"{SUITE_DIR}/{name}/{case['id']}.json"
                    self.out[path] = dump(vector)
                    manifest.append({"id": case["id"], "suite": name, "role": case["role"], "kind": case["kind"],
                                     "file": path[len(VECTORS) + 1:], "covers": case["covers"]})
            finally:
                self._end_suite()
        manifest.sort(key=lambda m: m["id"])
        self.out[MANIFEST] = dump({"suites": built, "vectors": manifest})

    def _map_text(self, name: str) -> str:
        """The text of a boundary-map file a case names: a suite's own map, else a world version."""
        found = self.derived_paths["map"].get(name)
        if found is None:
            if name not in {m["version"] for m in self.world["boundary_maps"]}:
                raise ValueError(f"unknown boundary map {name!r}")
            found = f"fixtures/boundary-maps/{name}.json"
        return self.out[f"{VECTORS}/{found}"].decode("utf-8")

    def vector(self, suite: dict, case: dict) -> dict:
        world = self.world
        kind = KINDS.get(case.get("kind"))
        if kind is None:
            raise ValueError(f"{case['id']}: unknown or missing kind {case.get('kind')!r}")
        if case["role"] not in kind.roles:
            raise ValueError(f"{case['id']}: the role {case['role']!r} cannot receive a {case['kind']!r}")
        defaults = suite.get("expected_defaults")
        base_ctx = self.ctx(request_jti=det_uuid(case["id"] + "-request"), defaults=defaults)
        compact = None
        if case.get("request") is not None:
            compact = self.signed(case["request"], suite, kind.request_typ, base_ctx)
        ctx = self.ctx(request_jti=base_ctx.request_jti, request_jws=compact, defaults=defaults)

        context = copy.deepcopy(suite["contexts"][case["context"]])
        context.update(copy.deepcopy(case.get("context_set", {})))
        context = self._context_paths(resolve(context, ctx))
        context["time"] = world["time"]
        context.setdefault("supported_versions", world["ois"]["supported_versions"])  # the world's, unless the case gives its own

        def response() -> dict:
            spec = case["response"]
            return {"status": spec.get("status", 200), "content_type": spec.get("content_type", "application/jose"),
                    "body": self.signed(spec, suite, kind.response_typ, ctx)}

        if kind.http_path:
            http = case.get("http", {})
            address = http.get("remote_address", context.get("remote_address"))
            if address is None:  # the receiver's per-address rate needs it (SB-0626, SB-0552)
                raise ValueError(f"{case['id']}: a {case['kind']!r} needs a remote_address, in its context or in http")
            inp = {"method": "POST", "path": kind.http_path, "content_type": "application/jose",
                   "remote_address": address, "body": compact}
            inp.update(http)
        elif case["kind"] in ("area-answer", "id-answer"):
            client_context = resolve(copy.deepcopy(case["client_context"]), ctx)
            answered_from = client_context.pop("answered_from")
            context.update(client_context)
            inp = {"request": compact, "response": response(), "answered_from": answered_from}
        elif case["kind"] == "receipt":
            inp = {"request": compact, "response": response(), "answered_from": case["answered_from"]}
        elif case["kind"] == "list":
            inp = {"fetched_from": case["fetched_from"], "as": case["as"], "body": compact}
        elif case["kind"] == "boundary-map":
            inp = {"fetched_from": case["fetched_from"], "body": self._map_text(case["map"])}
        else:  # check-in-plan
            inp = {}
        out = {"id": case["id"], "title": case["title"], "role": case["role"], "kind": case["kind"], "covers": case["covers"]}
        if "basis" in case:
            out["basis"] = case["basis"]
        out.update({"time": world["time"], "input": inp, "context": context,
                    "expected": resolve(copy.deepcopy(case["expected"]), ctx)})
        return out


def generate(root: Path) -> dict[str, bytes]:
    """Every generated file as {path relative to the repository root: bytes}, in generation order."""
    b = Builder(root)
    b.build_pki()
    b.build_boundary_maps()
    b.build_signed_fixtures()
    b.build_fleets()
    b.build_examples()
    b.build_vectors()
    return b.out


def write(files: dict[str, bytes], out_root: Path) -> None:
    stray = [rel for rel in files if not rel.startswith(WRITABLE)]
    if stray:
        raise ValueError(f"the generator writes only under {' and '.join(WRITABLE)}: {stray[:3]}")
    for rel, data in files.items():
        path = out_root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--all", action="store_true", help="regenerate everything (the default)")
    parser.add_argument("--root", help="repository root holding the inputs (default: this checkout)")
    parser.add_argument("--out", help="write under this root instead of the repository root")
    args = parser.parse_args(argv)
    root = repo_root(args.root)
    files = generate(root)
    write(files, Path(args.out).resolve() if args.out else root)
    print(f"generated {len(files)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
