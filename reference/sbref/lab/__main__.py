"""`python -m sbref.lab init DIR`, `serve DIR`, `refresh DIR`: a local trial on TEST-ONLY keys (see `kit.py`)."""

from __future__ import annotations

import argparse
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TextIO

from ..http import HttpRequest, HttpResponse
from ..run.server import Server
from . import kit


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m sbref.lab", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    start = commands.add_parser("init", help="write a whole trial into a new folder")
    start.add_argument("directory", type=Path)
    start.add_argument("--now", type=int, metavar="SECONDS", help="the time (for tests)")
    start.add_argument("--map", type=Path, metavar="FILE", help="a boundary-map file of your own, copied byte for byte (needs --state)")
    start.add_argument("--state", metavar="CODE", help="with --map: the state's code, two small letters")
    start.add_argument("--regions", nargs="+", metavar="CODE", help="with --map: the regions the trial claims (default: all the state's)")
    start.add_argument("--flights-in", metavar="CODE", help="with --map: the region the lab's two flights are placed in (default: the first)")
    for name, port in kit.PORTS.items():
        start.add_argument(f"--{name}-port", type=int, default=port, help=f"the {name} port on 127.0.0.1 (default {port})")
    serve = commands.add_parser("serve", help="serve what the authority and the CA publish")
    serve.add_argument("directory", type=Path)
    again = commands.add_parser("refresh", help="what a trial's scheduled job does")
    again.add_argument("directory", type=Path)
    again.add_argument("--now", type=int, metavar="SECONDS", help="the time (for tests)")
    return parser


def _serve(directory: Path, out: TextIO) -> None:
    import json

    port = json.loads((directory / "lab.json").read_text(encoding="utf-8"))["ports"]["web"]
    files = kit.served_files(directory)

    def handle(request: HttpRequest) -> HttpResponse:
        path = next((p for p in files if request.path.endswith(p)), None)
        if path is None or not files[path].is_file():
            return HttpResponse(404, {}, "text/plain", b"not found")
        kind = "application/jose" if path.endswith(".jws") else "text/plain"
        return HttpResponse(200, {}, kind, files[path].read_bytes())

    server = Server("127.0.0.1", port, {path: ("GET", 0) for path in files}, handle)
    server.start()
    print(f"serving {len(files)} files on 127.0.0.1:{port}", file=out, flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        server.stop()


def run(argv: Sequence[str], clock: Callable[[], int], out: TextIO, err: TextIO) -> int:
    """0 done, 2 refused or wrongly used."""
    try:
        args = _parser().parse_args(list(argv))
    except SystemExit as stop:
        return int(stop.code or 0)
    now = getattr(args, "now", None)
    now = clock() if now is None else now
    try:
        if args.command == "init":
            ports = {name: getattr(args, f"{name}_port") for name in kit.PORTS}
            target = kit.init(args.directory, now, ports, map_file=args.map, state=args.state, regions=args.regions, flights_in=args.flights_in)
            # READING R6-4: a map file with a shape that is not a polygon is used all the same (SB-5506): `init` goes on and
            # names the regions in its printed line.
            odd = kit.unsound_regions(target) if args.map is not None else ()
            warning = f"; the map file has shapes that are not polygons (SB-5506), in {', '.join(odd)}" if odd else ""
            print(f"a trial is in {target}; read {target / 'README.md'}{warning}", file=out)
        elif args.command == "refresh":
            for line in kit.refresh(args.directory.resolve(), now):
                print(line, file=out)
        else:
            _serve(args.directory.resolve(), out)
    except (kit.LabError, OSError, ValueError) as exc:
        print(f"refused: {exc}", file=err)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:], lambda: int(time.time()), sys.stdout, sys.stderr))
