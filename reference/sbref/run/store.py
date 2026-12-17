"""A durable store: one directory of JSON files, each written to a temporary file and then moved into place.

What a restart must not lose (SB-0251, SB-0534, SB-0570, SB-0571, SB-0572, SB-1025): the lists and statements with the
time each was fetched, the CRLs with their fetch times, the boundary-map files, every check-in and receipt in full,
the record of first verification, and the times of the schedule.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterator, Mapping
from pathlib import Path


class Store:
    """Namespaces of keys, each key one file; and append-only logs of JSON lines."""

    def __init__(self, directory: str | Path) -> None:
        self._root = Path(directory)
        self._root.mkdir(parents=True, exist_ok=True)

    def _folder(self, namespace: str) -> Path:
        folder = self._root / namespace
        folder.mkdir(parents=True, exist_ok=True)
        return folder

    @staticmethod
    def _name(key: str) -> str:
        return hashlib.sha256(key.encode("utf-8")).hexdigest()[:40] + ".json"

    def _write(self, path: Path, text: str) -> None:
        temporary = path.with_name(path.name + ".tmp")
        with temporary.open("w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)

    def put(self, namespace: str, key: str, value: object) -> None:
        """Write one value under a key, whole or not at all."""
        path = self._folder(namespace) / self._name(key)
        self._write(path, json.dumps({"key": key, "data": value}, separators=(",", ":")))

    def get(self, namespace: str, key: str, default: object = None) -> object:
        """The value under a key, or the default."""
        path = self._folder(namespace) / self._name(key)
        if not path.is_file():
            return default
        return json.loads(path.read_text(encoding="utf-8"))["data"]

    def delete(self, namespace: str, key: str) -> None:
        """Remove a key."""
        (self._folder(namespace) / self._name(key)).unlink(missing_ok=True)

    def items(self, namespace: str) -> Iterator[tuple[str, object]]:
        """Every key of a namespace with its value, in the order of the keys."""
        found = []
        for path in self._folder(namespace).glob("*.json"):
            record = json.loads(path.read_text(encoding="utf-8"))
            found.append((record["key"], record["data"]))
        yield from sorted(found, key=lambda pair: pair[0])

    def append(self, log: str, row: Mapping[str, object]) -> None:
        """Add one JSON line to a log, flushed to disk."""
        path = self._root / f"{log}.jsonl"
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row, separators=(",", ":")) + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def rows(self, log: str) -> list[dict[str, object]]:
        """Every line of a log."""
        path = self._root / f"{log}.jsonl"
        if not path.is_file():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


class MemoryStore(Store):
    """A store that keeps nothing across a restart: for the mutation that must turn a restart test red, and for
    callers that want no files."""

    def __init__(self) -> None:  # noqa: D107
        self._values: dict[tuple[str, str], object] = {}
        self._logs: dict[str, list[dict[str, object]]] = {}

    def put(self, namespace: str, key: str, value: object) -> None:
        self._values[(namespace, key)] = json.loads(json.dumps(value))

    def get(self, namespace: str, key: str, default: object = None) -> object:
        return self._values.get((namespace, key), default)

    def delete(self, namespace: str, key: str) -> None:
        self._values.pop((namespace, key), None)

    def items(self, namespace: str) -> Iterator[tuple[str, object]]:
        yield from sorted((k, v) for (n, k), v in self._values.items() if n == namespace)

    def append(self, log: str, row: Mapping[str, object]) -> None:
        self._logs.setdefault(log, []).append(json.loads(json.dumps(row)))

    def rows(self, log: str) -> list[dict[str, object]]:
        return list(self._logs.get(log, []))
