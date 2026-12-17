"""Protocol parameters, mirroring the table in spec/14-parameters.md.

Filled by hand: each key is a parameter ID such as "P-01", each value is
(number, unit) exactly as the table writes them. The traceability check compares
the two and reports any difference.
"""
from __future__ import annotations

# The specification's version (CONTRIBUTING.md, "Versions and tags"); printed in the licence notice page of the edition.
SPEC_VERSION = "0.0.0-rc.1"

PARAMETERS: dict[str, tuple[int | float, str]] = {
    "P-01": (30, "s"),
    "P-02": (5, "s"),
    "P-03": (99, "%"),
    "P-04": (30, "s"),
    "P-05": (65, "s"),
    "P-06": (1, "h"),
    "P-07": (24, "h"),
    "P-08": (24, "h"),
    "P-09": (28, "days"),
    "P-10": (1, "year"),
    "P-11": (90, "days"),
    "P-12": (3, "years"),
    "P-13": (7, "days"),
    "P-14": (48, "h"),
    "P-15": (5, "days"),
    "P-16": (30, "days"),
    "P-17": (64, "credentials"),
    "P-18": (24, "h"),
    "P-19": (12, "h"),
    "P-20": (4, "endpoints"),
    "P-21": (1, "per minute"),
    "P-23": (256, "kB"),
    "P-24": (50, "regions"),
    "P-25": (1000, "vertices"),
    "P-26": (500, "IDs"),
    "P-27": (2000, "flights"),
    "P-28": (500, "flights"),
    "P-29": (100, "zones"),
    "P-30": (0.25, "NM"),
    "P-31": (1, "h"),
    "P-32": (5, "s"),
    "P-33": (10, "s"),
    "P-34": (10, "clients"),
    "P-35": (5, "s"),
    "P-36": (3, "polls"),
    "P-37": (30, "s"),
    "P-38": (60, "s"),
    "P-39": (25, "%"),
    "P-40": (10, "min"),
    "P-41": (1, "per minute"),
    "P-42": (1, "h"),
    "P-43": (24, "h"),
    "P-44": (18, "h"),
    "P-45": (90, "days"),
    "P-46": (90, "days"),
    "P-47": (14, "days"),
    "P-48": (2048, "kB"),
    "P-49": (500, "flights"),
    "P-50": (100, "vertices"),
    "P-51": (200, "characters"),
    "P-52": (4, "contacts"),
}

# The codes of core 0.0, V0, as section 9 lists them (decision 0064): the traceability check compares each list with the
# section's tables, and the tools compare every code a message that names core 0.0 carries with them (sbtools.codes). The
# schemas check a code by its form only, since a later minor may add one.
ERROR_CODES: dict[str, tuple[int, str]] = {  # code: (HTTP status, class), as the table "Codes" gives them
    "request-too-large": (413, "fix"),
    "rate-limited": (429, "wait"),
    "unavailable": (503, "wait"),
    "malformed": (400, "fix"),
    "unsupported-version": (400, "fix"),
    "clock-skew": (401, "fix"),
    "unauthenticated": (401, "stop"),
    "too-complex": (413, "fix"),
    "credential-invalid": (403, "stop"),
    "scope-not-granted": (403, "stop"),
    "area-outside-scope": (403, "fix"),
    "ois-not-authorized": (403, "stop"),
    "ois-blocked": (403, "stop"),
}
WARNING_CODES: tuple[str, ...] = ("region-dropped", "credential-rejected", "truncated")
DROP_REASONS: tuple[str, ...] = ("outside-authorization", "capped")  # of a `region-dropped` warning and of a dropped item
SUB_REASONS: tuple[str, ...] = (
    "malformed", "unknown-claim", "wrong-purpose", "issuer-not-trusted", "signature-invalid", "crl-stale", "expired",
    "not-yet-valid", "outlives-signer", "boundary-map-unknown", "limit-not-evaluable", "no-revocation-list", "revoked",
    "no-valid-parent", "not-delegable", "wrong-subject", "client-not-listed",
)
FAULT_REPORT_CODES: tuple[str, ...] = (
    "signature-invalid", "signer-mismatch", "request-mismatch", "malformed", "content-invalid", "endpoints-changed",
    "level-not-met",
)
