"""The version a message names against the versions a receiver supports (SB-1304, SB-1311; design 13.9)."""

from sbref import versions

CORE = [{"core": "0.0"}]
WITH_PROFILE = [{"core": "0.0"}, {"core": "0.0", "profiles": {"xa": "1.2"}}]


def test_core_major_decides_without_a_profile() -> None:
    assert versions.supports(CORE, {"core": "0.0"})
    assert versions.supports(CORE, {"core": "0.7"})  # any minor of a major it supports (SB-1304)
    assert not versions.supports(CORE, {"core": "1.0"})
    assert not versions.supports(CORE, "0.0")  # an sb_ver that fails its schema names no version


def test_a_profile_the_receiver_does_not_know_is_not_supported() -> None:
    assert not versions.supports(CORE, {"core": "0.0", "profiles": {"xa": "1.0"}})
    assert not versions.supports(WITH_PROFILE, {"core": "0.0", "profiles": {"xb": "1.0"}})
    assert not versions.supports(WITH_PROFILE, {"core": "0.0", "profiles": {"xa": "1.0", "xb": "1.0"}})


def test_a_profile_is_matched_by_its_major() -> None:
    assert versions.supports(WITH_PROFILE, {"core": "0.0", "profiles": {"xa": "1.0"}})
    assert versions.supports(WITH_PROFILE, {"core": "0.3", "profiles": {"xa": "1.9"}})  # minors never count
    assert not versions.supports(WITH_PROFILE, {"core": "0.0", "profiles": {"xa": "2.0"}})
    assert versions.supports(WITH_PROFILE, {"core": "0.0"})  # the core alone, when the receiver lists it


def test_the_profile_must_sit_with_the_core_major_asked() -> None:
    supported = [{"core": "0.0"}, {"core": "1.0", "profiles": {"xa": "1.0"}}]
    assert not versions.supports(supported, {"core": "0.0", "profiles": {"xa": "1.0"}})
    assert versions.supports(supported, {"core": "1.0", "profiles": {"xa": "1.0"}})
