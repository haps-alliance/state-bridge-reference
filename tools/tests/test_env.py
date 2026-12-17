"""The envelope suite (TV-ENV): the receiver rules of section 1 that its vectors rely on.

Each test is written from the requirement it names. The vectors of the suite are computed twice: by the real verifier,
where they must agree, and by a mutant of `tools/sbtools`, a copy in a temporary folder with one shared check changed,
where the vectors named must disagree. The mutant runs in a subprocess whose import path holds only the copy, with the
worktree as the root of the vectors and schemas (the copy's `paths.repo_root` default would point at the temporary
folder). The real files are never edited.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

from conftest import REPO, TOOLS
from protocol_helpers import VREL
from sbtools.verifier import compare, compute

ENV = REPO / VREL / "suites" / "env"

# What each vector is, by the number it carries.
ANSWER_ROOT, ANSWER_UNRELATED, ANSWER_X5T, ANSWER_ES384 = 1, 2, 4, 5
ES384_P256_KEY = 8
QUERY_ROOT, QUERY_UNRELATED, QUERY_X5T = 9, 10, 12
FORBIDDEN_HEADERS = (16, 17, 18, 19, 20)  # crit, b64, jku, jwk, x5u


def vector(n: int) -> dict:
    return json.loads((ENV / f"TV-ENV-{n:03d}.json").read_text(encoding="utf-8"))


def real_differences(n: int) -> list[str]:
    v = vector(n)
    return compare(v["expected"], compute(v, REPO))


_RUNNER = textwrap.dedent("""
    import json, sys
    from pathlib import Path
    from sbtools.verifier import compare, compute
    root, files = Path(sys.argv[1]), sys.argv[2:]
    out = {}
    for f in files:
        v = json.loads(Path(f).read_text(encoding="utf-8"))
        try:
            out[v["id"]] = compare(v["expected"], compute(v, root))
        except Exception as e:  # a mutant may break the verifier itself: that is a disagreement too
            out[v["id"]] = [f"the verifier failed: {type(e).__name__}: {e}"]
    print(json.dumps(out))
""")


def mutant_differences(tmp_path: Path, numbers, edits: dict[str, tuple[str, str]]) -> dict[int, list[str]]:
    """The differences between each vector's expected outcome and what a mutant of tools/sbtools computes.
    edits maps a file of sbtools (relative path) to the (old, new) text replaced in the copy, once."""
    copy_root = tmp_path / "tools"
    shutil.copytree(TOOLS / "sbtools", copy_root / "sbtools", ignore=shutil.ignore_patterns("__pycache__"))
    for rel, (old, new) in edits.items():
        path = copy_root / "sbtools" / rel
        source = path.read_text(encoding="utf-8")
        assert source.count(old) == 1, f"{old!r} is not exactly once in {rel}"
        path.write_text(source.replace(old, new), encoding="utf-8")
    files = [str(ENV / f"TV-ENV-{n:03d}.json") for n in numbers]
    env = {**os.environ, "PYTHONPATH": str(copy_root), "PYTHONDONTWRITEBYTECODE": "1"}
    proc = subprocess.run([sys.executable, "-c", _RUNNER, str(REPO), *files], capture_output=True, text=True, cwd=tmp_path, env=env)
    assert proc.returncode == 0, proc.stderr
    by_id = json.loads(proc.stdout)
    return {n: by_id[f"TV-ENV-{n:03d}"] for n in numbers}


def test_every_envelope_vector_agrees_with_the_verifier():
    """No mutation: the baseline of the tests below. Every vector of the suite agrees with the real verifier."""
    numbers = range(1, len(list(ENV.glob("TV-ENV-*.json"))) + 1)
    assert {n: real_differences(n) for n in numbers if real_differences(n)} == {}


def test_x5t_must_be_the_thumbprint_of_the_first_certificate(tmp_path):
    """SB-0137. Mutation: `envelope.thumbprint_matches` returns True. An answer and a request whose x5t#S256 names a
    later certificate then get through: the answer is kept, the request is accepted."""
    numbers = (ANSWER_X5T, QUERY_X5T)
    assert [real_differences(n) for n in numbers] == [[], []]
    mutated = mutant_differences(tmp_path, numbers, {
        "verifier/envelope.py": ('        return header["x5t#S256"] == jws.thumbprint(base64.b64decode(header["x5c"][0], validate=True))',
                                 '        return True')})
    assert all(mutated[n] for n in numbers), mutated


def test_forbidden_header_members_are_malformed(tmp_path):
    """SB-0138. Mutation: `envelope.read` skips the `common/jws-header.json` check. A check-in whose header carries
    crit, b64, jku, jwk or x5u is then read, and accepted."""
    assert [real_differences(n) for n in FORBIDDEN_HEADERS] == [[]] * len(FORBIDDEN_HEADERS)
    mutated = mutant_differences(tmp_path, FORBIDDEN_HEADERS, {
        "verifier/envelope.py": ('if schemas.errors("common/jws-header.json", parsed.header) or parsed.header.get("typ") != typ:',
                                 'if parsed.header.get("typ") != typ:')})
    assert all(mutated[n] for n in FORBIDDEN_HEADERS), mutated


def test_extra_certificates_in_x5c_are_accepted(tmp_path):
    """SB-0135. Mutation: `certcheck._build_path` (reached through `held.check_cert`) returns None when a certificate
    of x5c is not on the path it built. The root is on the path, so the vectors that add it stay green; the vectors
    that add an unrelated certificate turn red."""
    numbers = (ANSWER_ROOT, ANSWER_UNRELATED, QUERY_ROOT, QUERY_UNRELATED)
    assert [real_differences(n) for n in numbers] == [[]] * 4
    mutated = mutant_differences(tmp_path, numbers, {
        "certcheck.py": ("        if _der(current) in anchor_ders:\n            return path\n",
                         "        if _der(current) in anchor_ders:\n"
                         "            return path if all(_der(c) in {_der(p) for p in path} for c in chain) else None\n")})
    assert mutated[ANSWER_UNRELATED] and mutated[QUERY_UNRELATED], mutated
    assert not mutated[ANSWER_ROOT] and not mutated[QUERY_ROOT], mutated


def test_the_signature_follows_the_algorithm_named(tmp_path):
    """SB-0132, SB-0642. Mutation: `jws.verify` takes the algorithm from the key's curve, not from `alg`. A request
    that names ES384 but is signed with a P-256 key then verifies, and is accepted; OIS Y's ES384 answer stays
    accepted."""
    numbers = (ES384_P256_KEY, ANSWER_ES384)
    assert [real_differences(n) for n in numbers] == [[], []]
    mutated = mutant_differences(tmp_path, numbers, {
        "jws.py": ("    curve_name, hash_cls = _ALGS[alg]\n",
                   "    curve_name, hash_cls = _ALGS['ES256' if public_key.curve.name == 'secp256r1' else 'ES384']\n")})
    assert mutated[ES384_P256_KEY] and not mutated[ANSWER_ES384], mutated
