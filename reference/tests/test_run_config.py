"""The config, the command line, the store and the outbox (SB-0201, SB-0271, SB-0536, SB-0933, SB-0937)."""

import json
import os

import pytest
from conftest import VECTORS, identity
from run_support import CLIENT, NOW, OIS, FakeClock, base_config, make_world, refused

from sbref import jose
from sbref.faults import OwedReport
from sbref.http import HttpRequest, HttpResponse
from sbref.run import __main__ as command
from sbref.run import config as cfg
from sbref.run.reactions import Outbox
from sbref.run.store import Store
from sbref.run.transport import Failure


def write_config(tmp_path, role: str, **over) -> str:  # noqa: ANN003
    path = tmp_path / f"{role}.json"
    path.write_text(json.dumps(base_config(tmp_path, role, **over)), encoding="utf-8")
    return str(path)


def check(tmp_path, capsys, role: str = "ois", **over):  # noqa: ANN003, ANN201
    code = command.main([role, "--config", write_config(tmp_path, role, **over), "--check"], FakeClock())
    return code, capsys.readouterr().out


def test_check_prints_what_the_node_holds_and_exits(tmp_path, capsys) -> None:
    code, out = check(tmp_path, capsys)
    held = json.loads(out)
    assert code == 0 and held["own_id"] == OIS and held["trust_anchors"] == 1
    assert {(entry["issuer"].split(":")[-1], entry["list"]) for entry in held["lists"]} >= {("authority-a", "authority-statement")}
    assert len(held["crls"]) == 4 and held["own_certificate"] == {"passes": True, "failures": []}


def test_sb_0271_the_own_certificate_is_checked_before_it_signs(tmp_path, capsys) -> None:
    pki = VECTORS / "pki"  # a certificate that expired in September
    over = {"key_file": str(pki / "TEST-ONLY-client-v-expired.key.pem"), "chain_file": str(pki / "TEST-ONLY-client-v-expired.cert.pem")}
    code, out = check(tmp_path, capsys, "client", **over)
    held = json.loads(out)
    assert code == 1 and held["own_certificate"]["passes"] is False and "dates" in held["own_certificate"]["failures"]


def test_the_signing_key_is_never_printed(tmp_path, capsys) -> None:
    code, out = check(tmp_path, capsys)
    key = open(base_config(tmp_path, "ois")["key_file"], encoding="utf-8").read()
    body = [line for line in key.splitlines() if line and not line.startswith("-")]
    assert code == 0 and "PRIVATE KEY" not in out and not any(line in out for line in body if len(line) > 20)


def test_a_config_that_cannot_be_used_says_so(tmp_path, capsys) -> None:
    path = tmp_path / "broken.json"
    path.write_text(json.dumps({"role": "ois"}), encoding="utf-8")
    assert command.main(["ois", "--config", str(path), "--check"], FakeClock()) == 2
    assert "no `own_id`" in capsys.readouterr().err
    assert command.main(["client", "--config", write_config(tmp_path, "ois"), "--check"], FakeClock()) == 2


def test_sb_0536_a_boundary_map_file_must_match_its_configured_hash(tmp_path) -> None:
    over = {"boundary_maps": [{"version": "bm-1", "file": base_config(tmp_path, "ois")["boundary_maps"][0]["file"], "sha256": "AAAA"}]}
    config = cfg.parse(base_config(tmp_path, "ois", **over), tmp_path)
    with pytest.raises(cfg.ConfigError, match="SHA-256"):
        cfg.holdings_of(config, NOW)


def test_sb_0626_per_address_rate_limit(tmp_path) -> None:
    world = make_world(tmp_path, ois_over={"rate": {"requests": 2, "window_s": 60}})
    request = HttpRequest("POST", "/statebridge/v0/area-queries", "application/jose", "198.51.100.9", b"x")
    statuses = [world.ois.handle(request, NOW + n).status for n in range(3)]
    assert statuses[:2] == [400, 400] and statuses[2] == 429
    assert int(world.ois.handle(request, NOW + 3).headers["Retry-After"]) >= 1  # SB-0908


def test_the_store_writes_a_value_whole_or_not_at_all(tmp_path, monkeypatch) -> None:
    store = Store(tmp_path / "s")
    store.put("lists", "k", {"v": 1})

    def broken(*args: object) -> None:
        raise OSError("the disk went away")

    monkeypatch.setattr(os, "replace", broken)
    with pytest.raises(OSError):
        store.put("lists", "k", {"v": 2})
    monkeypatch.undo()
    assert store.get("lists", "k") == {"v": 1} and [value for _k, value in store.items("lists")] == [{"v": 1}]


def report(code: str, receiver: str, number: int) -> OwedReport:
    key, x5c = identity("client-v")
    claims = {"iss": CLIENT, "aud": receiver, "iat": NOW, "jti": f"5a6b7c8d-1111-4222-8333-44445555{number:04d}",
              "sb_ver": {"core": "0.0"}, "message": {"jti": "5a6b7c8d-1111-4222-8333-444455556666", "sha256": "x" * 43}, "code": code}  # fmt: skip
    return OwedReport(f"https://{receiver.split(':')[-1]}.example.test/statebridge/v0/fault-reports", jose.sign(claims, "sb-fault-report+jwt", key, x5c))


def test_sb_0933_one_fault_report_a_minute_to_any_one_receiver() -> None:
    box = Outbox()
    box.add(report("malformed", OIS, 1))
    box.add(report("content-invalid", OIS, 2))
    box.add(report("malformed", "urn:sb:test:ois-y", 3))
    first = box.due(NOW)
    assert [jose.parse(r.report).claims["aud"] for r in first] == [OIS, "urn:sb:test:ois-y"]  # one for each receiver
    assert box.due(NOW + 59) == []
    second = box.due(NOW + 60)
    assert [jose.parse(r.report).claims["code"] for r in second] == ["content-invalid"]  # and the next, a minute on


def test_sb_0937_a_report_refused_or_left_without_a_receipt_is_alerted_and_never_resent() -> None:
    box = Outbox()
    owed = report("malformed", OIS, 1)
    box.add(owed)
    box.due(NOW)
    for result in (Failure(False, "timeout"), refused(429, "rate-limited"), HttpResponse(202, {}, "application/jose", b"a.b.c")):
        notes = box.sent(owed, result, NOW)
        assert notes.rows  # logged
    assert box.sent(owed, Failure(False, "timeout"), NOW).alerts[0]["code"] == "fault-report-unanswered"
    assert box.sent(owed, refused(429, "rate-limited"), NOW).alerts[0]["code"] == "fault-report-refused"
    assert box.due(NOW + 3600) == []  # never sent again
