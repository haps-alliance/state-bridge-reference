"""`python -m sbref.run ois --config FILE` and `python -m sbref.run client --config FILE`.

The server in a thread, a loop that calls `tick` about once a second, log rows and alerts as JSON lines on stdout,
and, for a client, the picture written to `data_dir/picture.json` at each change. `--check` loads the config, builds
the node, prints what it holds and exits without listening.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
import uuid
from pathlib import Path

from .clock import Clock, SystemClock
from .config import ConfigError, load
from .node import ClientNode, OisNode
from .reactions import Notes, log_time
from .server import Server
from .store import Store
from .transport import UrllibTransport


def _print(kind: str, rows: list[dict[str, object]]) -> None:
    for row in rows:
        sys.stdout.write(json.dumps({**row, "stream": kind}, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _build(arguments: argparse.Namespace, clock: Clock):  # noqa: ANN202
    config = load(arguments.config)
    if config.role != arguments.role:
        raise ConfigError(f"the config is for a {config.role}, not an {arguments.role}")
    transport = UrllibTransport(
        str(config.ca_file) if config.ca_file else None, config.test_addresses, config.test_routes
    )
    node_class = OisNode if config.role == "ois" else ClientNode
    node = node_class(
        config, transport, Store(config.data_dir), random.uniform, lambda: str(uuid.uuid4()), clock.now(), parallel=True
    )
    return config, node


def _server(config, node, clock) -> Server:  # noqa: ANN001
    """The node's HTTP server, not yet started."""
    return Server(
        config.listen.host, config.listen.port, node.routes,
        lambda request: node.handle(request, clock.now()), config.listen.tls_cert, config.listen.tls_key,
        trusted_proxies=config.listen.trusted_proxies,
    )  # fmt: skip


def _check(node, config, clock) -> int:  # noqa: ANN001
    """What the node holds, and its own certificate's check (SB-0271); a failure of it is the exit code."""
    held = node.held(clock.now())
    ok, failures = held.own_certificate
    print(json.dumps({
        "role": config.role, "own_id": config.own_id, "trust_anchors": held.anchors, "lists": list(held.lists),
        "crls": list(held.crls), "own_certificate": {"passes": ok, "failures": list(failures)},
    }, indent=2))  # fmt: skip
    return 0 if ok else 1


def main(argv: list[str] | None = None, clock: Clock | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m sbref.run")
    parser.add_argument("role", choices=("ois", "client"))
    parser.add_argument("--config", required=True)
    parser.add_argument("--check", action="store_true", help="load, build, print what is held, and exit")
    arguments = parser.parse_args(argv)
    clock = clock or SystemClock()
    try:
        config, node = _build(arguments, clock)
    except (ConfigError, OSError, ValueError) as exc:
        sys.stderr.write(f"{exc}\n")
        return 2
    if arguments.check:
        return _check(node, config, clock)
    held = node.held(clock.now())
    if not held.own_certificate[0]:  # SB-0271: the check is run before the node signs with its certificate
        sys.stderr.write(f"own certificate fails the certificate check: {held.own_certificate[1]}\n")
        return 1
    server = _server(config, node, clock)
    server.start()
    _print("log", [{"time": log_time(clock.now()), "event": "listening", "port": server.port, "role": config.role}])
    picture = Path(config.data_dir) / "picture.json"
    try:
        while True:
            notes: Notes = node.tick(clock.now())
            _print("log", notes.rows)
            _print("alert", notes.alerts)
            if config.role == "client":
                text, changed = node.picture_json(clock.now())
                if changed:
                    temporary = picture.with_name(picture.name + ".tmp")
                    temporary.write_text(text, encoding="utf-8")
                    os.replace(temporary, picture)
            time.sleep(1.0)
    except KeyboardInterrupt:
        return 0
    finally:
        server.stop()


if __name__ == "__main__":
    raise SystemExit(main())
