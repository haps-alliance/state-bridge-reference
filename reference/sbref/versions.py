"""The version a signed object names (section 13): its `sb_ver`, read by its core major and, for a message, by the
major of each profile it names (decisions 0010, 0052)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from . import schemas

_SB_VER_SCHEMA = "common/sb-ver.json"


def well_formed(sb_ver: object) -> bool:
    """SB-1311: the value passes the schema of an `sb_ver`."""
    return not schemas.errors(_SB_VER_SCHEMA, sb_ver)


def core_major(sb_ver: object) -> int | None:
    """The core major of an `sb_ver` that passes its schema; None for anything else."""
    if not well_formed(sb_ver):
        return None
    return int(sb_ver["core"].split(".")[0])  # type: ignore[index]


def _profile_majors(sb_ver: Mapping) -> dict[str, int]:
    """The major of each profile a well-formed `sb_ver` names; none when it names no profile."""
    return {code: int(version.split(".")[0]) for code, version in (sb_ver.get("profiles") or {}).items()}


def supports(supported: Iterable[object], sb_ver: object) -> bool:
    """SB-1304, SB-1311: a receiver supports the version a message names when one of the versions it supports has
    that core major and names each of the message's profiles at that profile's major. A profile the receiver
    does not know is one it does not support (design 13.9; decision 0010); minors never count."""
    major = core_major(sb_ver)
    if major is None:
        return False
    wanted = _profile_majors(sb_ver)  # type: ignore[arg-type]
    for version in supported:
        if core_major(version) != major:
            continue
        held = _profile_majors(version)  # type: ignore[arg-type]
        if all(held.get(code) == profile_major for code, profile_major in wanted.items()):
            return True
    return False


def core_order(version: Mapping[str, object]) -> tuple[int, ...]:
    """SB-1321: the order of two versions: their core major, then their core minor, whatever the order they are
    listed in; a version whose core does not read as numbers sorts below every other."""
    try:
        return tuple(int(part) for part in str(version["core"]).split("."))
    except (KeyError, ValueError):
        return (-1,)


def highest_usable(manifest: Iterable[Mapping[str, object]], listed: Iterable[object], now: int) -> Mapping[str, object] | None:
    """SB-1323, SB-1325: of the manifest's entries that the check-in lists, and that are not past their sunset (its
    sunset time at or before the clock), the highest by core major and then core minor; None when there is none."""
    candidates = [
        entry
        for entry in manifest
        if (entry.get("sunset") is None or entry["sunset"] > now)  # type: ignore[operator]
        and any(same(entry, version) for version in listed)
    ]
    return max(candidates, key=core_order, default=None)


def same(first: object, second: object) -> bool:
    """SB-0425, SB-0561: two versions are equal when their core and their profiles are, core and profiles alike;
    a version that names no profile has none. A manifest entry's status and sunset are no part of its version."""
    if not isinstance(first, Mapping) or not isinstance(second, Mapping):
        return False
    return first.get("core") == second.get("core") and (first.get("profiles") or {}) == (second.get("profiles") or {})
