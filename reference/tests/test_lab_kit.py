"""The lab kit: a whole local trial on TEST-ONLY keys (`python -m sbref.lab init`, `serve`, `refresh`)."""

import io
import json
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from authority_support import command as authority_command
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from run_support import NOW, FakeClock, FakeNet, id_source

from sbref import pki
from sbref.http import HttpRequest
from sbref.lab import __main__ as lab_command
from sbref.lab import kit
from sbref.run import config as cfg
from sbref.run.node import ClientNode, OisNode
from sbref.run.store import MemoryStore
from sbref.run.transport import Failure

REFERENCE = Path(__file__).resolve().parents[1]
HOUR = 3600
LOW = lambda low, high: low  # noqa: E731


def made(tmp_path, now: int = NOW) -> Path:
    return kit.init(tmp_path / "lab", now)


def load_crls(directory: Path) -> pki.CrlStore:
    return pki.CrlStore([x509.load_pem_x509_crl((directory / "pki" / f"{n}.crl.pem").read_bytes()).public_bytes(serialization.Encoding.DER) for n in ("root", "ca")])


def certificate(directory: Path, name: str) -> x509.Certificate:
    return x509.load_pem_x509_certificate((directory / "pki" / f"{name}.cert.pem").read_bytes())


def der(certificate_: x509.Certificate) -> bytes:
    return certificate_.public_bytes(serialization.Encoding.DER)


PROFILE = cfg.DEFAULT_PROFILE
LEAVES = (("authority", kit.AUTHORITY), ("ois", kit.OIS), ("client", kit.CLIENT))


def test_lab_pki_passes_the_certificate_check(tmp_path) -> None:
    directory = made(tmp_path)
    holdings_profile = cfg.parse({"role": "ois", "own_id": "x", "key_file": "k", "chain_file": "c", "states": [],
                                  "supported_versions": [], "data_dir": "d", "endpoints": ["https://x.example.test"]}, tmp_path).profile  # fmt: skip
    crls = load_crls(directory)
    for name, participant in LEAVES:
        chain = tuple(der(c) for c in x509.load_pem_x509_certificates((directory / "pki" / f"{name}.chain.pem").read_bytes()))
        demands = pki.Demands(issuer=participant, anchors=(der(certificate(directory, "root")),))
        checked = pki.check(chain, demands, crls, holdings_profile, NOW)
        assert checked.ok, (name, checked.failures)


def test_lab_certificates_follow_the_profile(tmp_path) -> None:
    directory = made(tmp_path)
    for name, participant in LEAVES:
        found = certificate(directory, name)
        assert pki.participant_ids(found) == (participant,)  # one participant ID as a URI
        usage = found.extensions.get_extension_for_class(x509.KeyUsage).value
        assert usage.digital_signature and not any(
            [usage.content_commitment, usage.key_encipherment, usage.data_encipherment, usage.key_agreement, usage.key_cert_sign, usage.crl_sign]
        )  # digitalSignature alone
        assert [o.dotted_string for o in found.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value] == [PROFILE["message_signing_eku"]]
        assert found.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
        points = found.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
        assert [n.value for p in points for n in p.full_name] == [kit.addresses()["ca_crl"]]
        assert (found.not_valid_after_utc - found.not_valid_before_utc).days <= 90
        assert "TEST-ONLY" in found.subject.rfc4514_string() and pki.level_of is not None


def test_lab_authority_files_count_for_a_receiver(tmp_path) -> None:
    directory = made(tmp_path)
    args = ["--anchor", str(directory / "pki" / "root.cert.pem"), "--crl", str(directory / "pki" / "root.crl.pem"), "--crl", str(directory / "pki" / "ca.crl.pem")]
    code, out, err = authority_command(directory / "authority" / "authority.json", "verify", *args, now=NOW)
    assert code == 0 and "does not count" not in out, out + err
    assert out.count("counts") >= 4  # the three lists and the credential


class LabNet(FakeNet):
    """The fake network, serving the lab's published files by path as `serve` does, read when asked."""

    def __init__(self, clock: FakeClock, directory: Path) -> None:
        super().__init__(clock)
        self.directory = directory

    def get(self, url: str, timeout_s: float):  # noqa: ANN201
        path = "/" + url.split("//", 1)[1].split("/", 1)[1]
        file = kit.served_files(self.directory).get(path)
        answer = file.read_bytes() if file is not None and file.is_file() else Failure(False, "not found")
        from run_support import Sent

        self.log.append(Sent(self.clock.now(), "get", url, b"", answer))
        return answer


def nodes_of(directory: Path, clock: FakeClock):  # noqa: ANN201
    net = LabNet(clock, directory)
    ois = OisNode(cfg.load(directory / "ois" / "ois.json"), net, MemoryStore(), LOW, id_source("o"), clock.now())
    client = ClientNode(cfg.load(directory / "client" / "client.json"), net, MemoryStore(), LOW, id_source("c"), clock.now())
    net.nodes[kit.HOSTS["ois"]], net.nodes[kit.HOSTS["client"]] = ois, client
    return net, ois, client


def test_lab_in_process_end_to_end(tmp_path) -> None:
    directory = made(tmp_path)
    clock = FakeClock()
    _net, ois, client = nodes_of(directory, clock)
    ois.tick(clock.now())
    assert kit.OIS in client.state.check_ins  # the OIS checked in
    client.tick(clock.now())
    shown = client.picture.snapshot(clock.now())
    assert len(shown["flights"]) == 2 and len(shown["cooperative_zones"]) == 1
    assert {f["operated_by"] for f in shown["flights"]} == {kit.OPERATOR} and not any(f["stale"] for f in shown["flights"])


def run_days(tmp_path, refresh: bool) -> list[bool]:
    """3 days on the fake clock, both nodes ticked each hour; whether the client got a verified answer each hour."""
    directory = made(tmp_path)
    clock = FakeClock()
    _net, ois, client = nodes_of(directory, clock)
    answered = []
    for hour in range(0, 72):
        clock.t = NOW + hour * HOUR
        if refresh and hour % 24 == 0 and hour:
            kit.refresh(directory, int(clock.now()))
        ois.tick(clock.now())
        notes = client.tick(clock.now())
        answered.append(any(r["event"] == "poll-answered" and r["kind"] == "area" for r in notes.rows))
    return answered


def test_lab_refresh_keeps_it_running_past_the_first_expiries(tmp_path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    with_refresh = run_days(tmp_path / "a", True)
    without = run_days(tmp_path / "b", False)
    assert all(with_refresh[1:]) and with_refresh[0]  # still polling with verified answers, hour after hour
    assert any(without[:40]) and not any(without[52:])  # the CRLs went past their grace after 48 h: the polls fail


def free_ports(count: int) -> list[int]:
    sockets = [socket.socket() for _ in range(count)]
    try:
        for held in sockets:
            held.bind(("127.0.0.1", 0))
        return [held.getsockname()[1] for held in sockets]
    finally:
        for held in sockets:
            held.close()


def can_bind() -> bool:
    try:
        free_ports(1)
        return True
    except OSError:
        return False


def wait_for_port(port: int, seconds: float = 15) -> bool:
    end = time.time() + seconds
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.5).close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def test_lab_live_on_the_system_clock(tmp_path, capsys) -> None:
    if not can_bind():
        pytest.skip("no local port can be bound on 127.0.0.1")
    web, ois_port, client_port = free_ports(3)
    directory = tmp_path / "lab"
    env = {"PYTHONPATH": str(REFERENCE), "PATH": "/usr/bin:/bin"}
    ran = subprocess.run([sys.executable, "-m", "sbref.lab", "init", str(directory), "--web-port", str(web), "--ois-port", str(ois_port),
                          "--client-port", str(client_port)], env=env, capture_output=True, text=True, cwd=tmp_path)  # fmt: skip
    assert ran.returncode == 0, ran.stderr
    logs = {name: tmp_path / f"{name}.out" for name in ("serve", "ois", "client")}
    commands = {
        "serve": [sys.executable, "-m", "sbref.lab", "serve", str(directory)],
        "client": [sys.executable, "-m", "sbref.run", "client", "--config", str(directory / "client" / "client.json")],
        "ois": [sys.executable, "-m", "sbref.run", "ois", "--config", str(directory / "ois" / "ois.json")],
    }
    processes = []
    try:
        for name, port in (("serve", web), ("client", client_port), ("ois", ois_port)):  # each listening before the next
            handle = logs[name].open("w")
            processes.append(subprocess.Popen(commands[name], env=env, stdout=handle, stderr=subprocess.STDOUT, cwd=tmp_path))
            assert wait_for_port(port), f"{name} did not listen: {logs[name].read_text()}"
        picture = directory / "client" / "data" / "picture.json"
        end = time.time() + 30
        found = {}
        while time.time() < end:
            if picture.is_file():
                try:
                    found = json.loads(picture.read_text(encoding="utf-8"))
                except ValueError:
                    found = {}
                if len(found.get("flights", [])) == 2:
                    break
            time.sleep(0.5)
        assert len(found.get("flights", [])) == 2 and len(found["cooperative_zones"]) == 1, logs["client"].read_text()[-2000:]
        assert '"event":"receipt-accepted"' in logs["ois"].read_text()
        assert '"event":"poll-answered"' in logs["client"].read_text()
        processes[2].terminate()  # the OIS stops: the client must neither storm it nor count it as down at once
        processes[2].wait(timeout=10)
        time.sleep(8)
        rows = [json.loads(line) for line in logs["client"].read_text().splitlines() if line.startswith("{")]
        failed = [row["kind"] for row in rows if row.get("event") == "poll-failed"]
        assert not any(row.get("event") == "ois-down" or row.get("code") == "ois-down" for row in rows)
        assert failed.count("id") <= 1 and failed.count("area") <= 1, failed
    finally:
        for process in processes:
            process.terminate()
        for process in processes:
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
        with capsys.disabled():
            for name in ("serve", "ois", "client"):
                lines = logs[name].read_text().splitlines()
                print(f"\n--- last lines of {name} ---")
                for line in lines[-3:]:
                    print(line[:300])


def test_lab_no_key_material_outside_keys(tmp_path) -> None:
    out, err = io.StringIO(), io.StringIO()
    target = tmp_path / "lab"
    assert lab_command.run(["init", str(target)], lambda: NOW, out, err) == 0
    assert lab_command.run(["refresh", str(target)], lambda: NOW + 86400, out, err) == 0
    for file in target.rglob("*"):
        if file.is_file() and "keys" not in file.relative_to(target).parts:
            assert b"PRIVATE KEY" not in file.read_bytes(), file
    assert "PRIVATE KEY" not in out.getvalue() + err.getvalue()
    keys = [f for f in (target / "keys").iterdir()]
    assert len(keys) == 5 and all(f.name.startswith("TEST-ONLY-") and (f.stat().st_mode & 0o777) == 0o600 for f in keys)
    if can_bind():  # and the third command prints none
        (web,) = free_ports(1)
        lab = tmp_path / "served"
        kit.init(lab, NOW, {"web": web})
        env = {"PYTHONPATH": str(REFERENCE), "PATH": "/usr/bin:/bin"}
        served = subprocess.Popen([sys.executable, "-m", "sbref.lab", "serve", str(lab)], env=env, stdout=subprocess.PIPE, text=True)
        try:
            first = served.stdout.readline()
        finally:
            served.terminate()
            served.wait(timeout=10)
        assert "serving" in first and "PRIVATE KEY" not in first


def test_lab_init_refuses_a_folder_in_the_repository(tmp_path) -> None:
    inside = kit.REPOSITORY / "lab-probe-folder"
    try:
        out, err = io.StringIO(), io.StringIO()
        assert lab_command.run(["init", str(inside)], lambda: NOW, out, err) == 2
        assert "inside the repository" in err.getvalue() and not inside.exists()
    finally:
        shutil.rmtree(inside, ignore_errors=True)
    occupied = tmp_path / "occupied"
    occupied.mkdir()
    (occupied / "a-file").write_text("x")
    assert lab_command.run(["init", str(occupied)], lambda: NOW, io.StringIO(), err := io.StringIO()) == 2
    assert "not empty" in err.getvalue()
    assert kit.init(tmp_path / "fine", NOW).is_dir()  # and a folder under the temporary directory is allowed
