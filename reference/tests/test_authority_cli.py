"""The commands of the authority tool, tested against the receivers of this reference and the fixtures."""

import json
import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from authority_support import (
    AUTHORITY, T0, command, offer_all, read_jws, receiver_holdings, verify_args, write_config,
)  # fmt: skip
from conftest import REPO, VECTORS, base_vector, fixture_text, keys_of
from cryptography.hazmat.primitives import serialization
from test_end_to_end import NOW, OIS, QUERY, client_of, post

from sbref import authz, jose
from sbref.authority import issue
from sbref.authority.config import load_signer, read_config
from sbref.authority.ledger import Ledger
from sbref.client import build_area_query
from sbref.conformance.context import load_holdings
from sbref.conformance.kinds import area_query as area_kind
from sbref.ois import area_query
from sbref.state import HeldFile
from sbref.trust import Trust

ENTITY, CLIENT = "urn:sb:test:entity-e", "urn:sb:test:client-v"
FIXTURE_SERIES = "624a2267-1f91-4f13-9e3c-7522923a22ff"
CREDENTIAL = ["credential", "--regions", "XAAA", "XAAB", "XAAC", "--scopes", "positions", "identification", "--days", "7",
              "--retention", "https://state-a.example.test/rules/retention"]  # fmt: skip


@pytest.fixture
def config_path(tmp_path) -> Path:
    return write_config(tmp_path)


def out_dir(config_path: Path) -> Path:
    return read_config(config_path).out_dir


def published(config_path: Path, now: int = T0) -> None:
    code, _out, err = command(config_path, "publish", now=now)
    assert code == 0, err


def issued(config_path: Path, sub: str, *more: str, now: int = T0) -> str:
    code, out, err = command(config_path, *CREDENTIAL[:1], "--sub", sub, *CREDENTIAL[1:], *more, now=now)
    assert code == 0, err
    return out.strip()


def seq_of(path: Path) -> int:
    return jose.parse(read_jws(path)).claims["seq"]


def test_published_lists_count_for_a_receiver(config_path) -> None:
    published(config_path)
    trust = Trust(receiver_holdings(T0))
    offers = offer_all(trust, out_dir(config_path))
    assert [(offered.outcome, offered.reason) for offered in offers] == [("used", None)] * 3
    assert trust.statement(AUTHORITY) is not None and trust.authority_revocations(AUTHORITY) is not None
    assert CLIENT in trust.clients()
    assert [listing.regions for listing in trust.listings(CLIENT)] == [("XAAA", "XAAB", "XAAC")]


def test_sb_0525_each_publish_raises_seq(config_path) -> None:
    published(config_path, T0)
    first = {name: read_jws(out_dir(config_path) / name) for name in ("statement.jws", "clients.jws", "revocations.jws")}
    published(config_path, T0 + 3600)
    trust = Trust(receiver_holdings(T0 + 3600), [HeldFile(text) for text in first.values()])
    assert trust.statement(AUTHORITY) is not None
    for offered in offer_all(trust, out_dir(config_path)):
        assert (offered.outcome, offered.held.seq) == ("used", 2)
    # A copy signed again with the old seq and other claims is not used by a receiver that holds the new one.
    config = read_config(config_path)
    signer = load_signer(config, lambda: "unused")
    old = issue.statement(replace(config, purpose="another"), signer, T0 + 7200, 1)
    kept = trust.offer("https://state-a.example.test/statement.jws", AUTHORITY, "authority-statement", old)
    assert (kept.outcome, kept.reason, kept.held.seq) == ("kept", "sequence", 2)


def holdings_with(config_path: Path):
    """The OIS of the base vector, with the lists of this authority in place of State A's fixtures."""
    vector, root = base_vector(), out_dir(config_path)
    base = load_holdings(vector, VECTORS)
    states = tuple(
        replace(unit, statements=((root / "statement.jws").read_text(encoding="utf-8").strip(),)) if unit.code == "xa" else unit
        for unit in base.states
    )
    kept = [held for held in base.lists if not jose.parse(held.raw).claims["iss"].endswith("authority-a")]
    ours = [HeldFile((root / name).read_text(encoding="utf-8").strip()) for name in ("clients.jws", "revocations.jws")]
    return vector, replace(base, states=states, lists=(*kept, *ours))


@pytest.mark.parametrize("delegated", [True, False])
def test_issued_credential_gets_an_answer(config_path, delegated) -> None:
    published(config_path, T0 - 3600)
    if delegated:
        mine = issued(config_path, ENTITY, "--delegable", "--series", FIXTURE_SERIES, now=1793318400)
        carried = [mine, fixture_text("fixtures/authorizations/D1.jws")]  # the delegation of the fixtures names this series
    else:
        mine = issued(config_path, CLIENT, now=1793318400)
        carried = [mine]
    vector, holdings = holdings_with(config_path)
    ois = area_kind._state(vector, holdings, VECTORS)
    request = build_area_query(client_of("aq/TV-AQ-023.json"), OIS, QUERY, carried, NOW)
    handled = area_query(ois, post("area-queries", request), NOW)
    assert handled.response.status == 200
    answer = jose.parse(handled.response.body.decode()).claims
    jti = jose.parse(mine).claims["jti"]
    assert jti in answer["area_applied"]["chains"][0]["authorizations"]
    assert answer["flights"] and all(jti in flight["credentials"] for flight in answer["flights"])


def test_sb_0302_reissue_keeps_series_new_jti(config_path) -> None:
    first = jose.parse(issued(config_path, ENTITY, "--delegable")).claims
    second = jose.parse(issued(config_path, ENTITY, "--delegable", "--series", first["series"], now=T0 + 3600)).claims
    third = jose.parse(issued(config_path, ENTITY, "--delegable", now=T0 + 7200)).claims
    assert second["series"] == first["series"] and second["jti"] != first["jti"]
    assert third["series"] != first["series"] and third["jti"] not in (first["jti"], second["jti"])
    ledger = Ledger.load(read_config(config_path).ledger_file)
    assert [(item.jti, item.series) for item in ledger.issued()[:2]] == [(first["jti"], first["series"]), (second["jti"], second["series"])]
    assert (out_dir(config_path) / "credentials" / f"{second['jti']}.jws").is_file()


def test_sb_0333_withdrawal_published_at_once_and_refused_by_the_ois(config_path) -> None:
    published(config_path, T0)
    mine = issued(config_path, CLIENT, "--delegable")
    jti = jose.parse(mine).claims["jti"]
    revocations = out_dir(config_path) / "revocations.jws"
    before = seq_of(revocations)

    def reason() -> str | None:
        trust = Trust(receiver_holdings(T0 + 120))
        offer_all(trust, out_dir(config_path))
        _key, x5c = keys_of(CLIENT)
        return authz.evaluate([mine], CLIENT, x5c, trust, {}, T0 + 120).links[0].reason

    assert reason() is None
    code, out, err = command(config_path, "withdraw", "--jti", jti, now=T0 + 60)
    assert code == 0, err
    claims = jose.parse(read_jws(revocations)).claims
    assert claims["seq"] == before + 1 and claims["jtis"] == [jti] and claims["iat"] == T0 + 60
    assert reason() == "revoked"
    assert seq_of(out_dir(config_path) / "statement.jws") == 1  # only the revocation list is signed again


def test_sb_1010_a_withdrawn_series_is_published_at_once(config_path) -> None:
    published(config_path)
    series = jose.parse(issued(config_path, ENTITY, "--delegable")).claims["series"]
    assert command(config_path, "withdraw", "--series", series, now=T0 + 5)[0] == 0
    claims = jose.parse(read_jws(out_dir(config_path) / "revocations.jws")).claims
    assert (claims["series"], claims["seq"]) == ([series], 2)


def test_a_refusal_is_status_2_and_changes_nothing(config_path) -> None:
    published(config_path)
    before = (read_config(config_path).ledger_file).read_bytes()
    code, out, err = command(config_path, "credential", "--sub", ENTITY, *CREDENTIAL[1:], "--delegable", now=T0 + 3 * 365 * 86400)
    assert code == 2 and out == "" and "SB-0311" in err
    assert read_config(config_path).ledger_file.read_bytes() == before
    assert not (out_dir(config_path) / "credentials").exists()
    code, _out, err = command(config_path, "credential", "--sub", ENTITY, "--regions", "XBBA", "--scopes", "positions", "--days", "1", "--retention", "r")
    assert code == 2 and "SB-0322" in err


def test_verify_reports_a_missing_crl(config_path) -> None:
    published(config_path)
    issued(config_path, ENTITY, "--delegable")
    code, out, _err = command(config_path, "verify", "--anchor", str(verify_args()[1]))
    lines = out.splitlines()
    assert code == 1 and len(lines) == 4
    assert all("does not count" in line and "crl-stale" in line for line in lines), lines
    code, out, _err = command(config_path, "verify", *verify_args())
    assert code == 0 and len(out.splitlines()) == 4 and "does not count" not in out, out


def test_verify_exits_1_for_a_list_signed_by_another_participant(config_path) -> None:
    published(config_path)
    other = jose.sign(jose.parse(read_jws(out_dir(config_path) / "clients.jws")).claims, "sb-list+jwt", *keys_of("urn:sb:test:client-v"))
    (out_dir(config_path) / "clients.jws").write_text(other, encoding="utf-8")
    code, out, _err = command(config_path, "verify", *verify_args())
    assert code == 1 and "clients.jws: does not count" in out


def test_verify_checks_that_a_missing_file_is_reported(config_path) -> None:
    published(config_path)
    (out_dir(config_path) / "revocations.jws").unlink()
    code, out, _err = command(config_path, "verify", *verify_args())
    assert code == 1 and "revocations.jws: does not count: the file is not in out_dir" in out


def test_show_prints_the_ledger_in_brief(config_path) -> None:
    published(config_path)
    jti = jose.parse(issued(config_path, ENTITY, "--delegable")).claims["jti"]
    command(config_path, "withdraw", "--jti", jti, now=T0 + 5)
    code, out, _err = command(config_path, "show")
    assert code == 0 and "data-clients: last seq 1" in out and "revocations: last seq 2" in out
    assert f"credential {jti}" in out and f"withdrawn jti {jti} until" in out


def key_bytes_of(config_path: Path) -> list[bytes]:
    config = read_config(config_path)
    pem = config.key_file.read_bytes()
    key = serialization.load_pem_private_key(pem, password=None)
    der = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return [pem.strip(), der, key.private_numbers().private_value.to_bytes(32, "big"), b"PRIVATE KEY"]


def assert_no_key(config_path: Path, *printed: str) -> None:
    config = read_config(config_path)
    held = [text.encode() for text in printed]
    for root in (config.out_dir, config.ledger_file):
        files = [root] if root.is_file() else [p for p in root.rglob("*") if p.is_file()]
        held += [p.read_bytes() for p in files]
    for secret in key_bytes_of(config_path):
        assert not any(secret in blob for blob in held)


def test_no_key_material_in_outputs(config_path, tmp_path) -> None:
    shown = []
    for argv in (
        ["publish"],
        [*CREDENTIAL[:1], "--sub", ENTITY, *CREDENTIAL[1:], "--delegable"],
        ["credential", "--sub", ENTITY, "--regions", "XBBA", "--scopes", "positions", "--days", "1", "--retention", "r"],
        ["show"],
        ["verify", *verify_args()],
    ):
        _code, out, err = command(config_path, *argv)
        shown += [out, err]
    jti = jose.parse(shown[2].strip()).claims["jti"]
    for argv in (["withdraw", "--jti", jti], ["verify", *verify_args()], ["show"]):
        _code, out, err = command(config_path, *argv, now=T0 + 10)
        shown += [out, err]
    wrong = write_config(tmp_path, key_file=str(VECTORS / "pki" / "TEST-ONLY-authority-b.key.pem"))
    _code, out, err = command(wrong, "publish")
    assert _code == 2 and "not the key of the first certificate" in err
    assert_no_key(config_path, *shown, out, err)
    assert_no_key(wrong, out, err)


def run_process(config_path: Path, *argv: str, now: int) -> subprocess.CompletedProcess:
    environment = {**os.environ, "PYTHONPATH": str(REPO / "reference")}
    return subprocess.run(
        [sys.executable, "-m", "sbref.authority", argv[0], "--config", str(config_path), "--now", str(now), *argv[1:]],
        capture_output=True, text=True, cwd=REPO, env=environment, check=False,
    )  # fmt: skip


def test_cli_end_to_end(config_path) -> None:
    done = run_process(config_path, "publish", now=T0)
    assert done.returncode == 0, done.stderr
    done = run_process(config_path, *CREDENTIAL[:1], "--sub", ENTITY, *CREDENTIAL[1:], "--delegable", now=T0)
    assert done.returncode == 0, done.stderr
    claims = jose.parse(done.stdout.strip()).claims
    assert claims["sub"] == ENTITY and claims["exp"] == T0 + 7 * 86400
    kept = run_process(config_path, "verify", *verify_args(), now=T0 + 60)
    assert kept.returncode == 0 and f"credential {claims['jti']}" in kept.stdout and "does not count" not in kept.stdout
    done = run_process(config_path, "withdraw", "--jti", claims["jti"], now=T0 + 120)
    assert done.returncode == 0, done.stderr
    after = run_process(config_path, "verify", *verify_args(), now=T0 + 180)
    assert after.returncode == 0, after.stdout
    assert f"credential {claims['jti']} (to {ENTITY}): counts: withdrawn, and a receiver refuses it: revoked" in after.stdout
    assert_no_key(config_path, done.stdout, done.stderr, after.stdout, after.stderr)
    help_text = run_process(config_path, "show", now=T0).stdout
    assert "revocations: last seq 2" in help_text
    manual = subprocess.run([sys.executable, "-m", "sbref.authority", "--help"], capture_output=True, text=True, cwd=REPO,
                            env={**os.environ, "PYTHONPATH": str(REPO / "reference")}, check=False)  # fmt: skip
    assert manual.returncode == 0 and "never creates, prints, logs or copies a key" in manual.stdout.replace("\n", " ")

