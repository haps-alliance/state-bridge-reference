"""SB-0915: the codes of core 0.0, as the tables of section 9 list them."""

# Code -> (HTTP status, class).
ERROR_CODES: dict[str, tuple[int, str]] = {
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

# The codes V0 sends only signed: those the table of section 9 marks "Yes" in its Signed column (SB-0917). A 429 and a
# 503 are never among them: they come unsigned, though a signed one is accepted once it passes the checks of SB-0152.
SIGNED_ONLY: frozenset[str] = frozenset(
    {
        "too-complex",
        "credential-invalid",
        "scope-not-granted",
        "area-outside-scope",
        "ois-not-authorized",
        "ois-blocked",
    }
)

WARNINGS: tuple[str, ...] = ("region-dropped", "credential-rejected", "truncated")

SUB_REASONS: tuple[str, ...] = (
    "malformed",
    "unknown-claim",
    "wrong-purpose",
    "issuer-not-trusted",
    "signature-invalid",
    "crl-stale",
    "expired",
    "not-yet-valid",
    "outlives-signer",
    "boundary-map-unknown",
    "limit-not-evaluable",
    "no-revocation-list",
    "revoked",
    "no-valid-parent",
    "not-delegable",
    "wrong-subject",
    "client-not-listed",
)

DROP_REASONS: tuple[str, ...] = ("outside-authorization", "capped")

FAULT_REPORT_CODES: tuple[str, ...] = (
    "signature-invalid",
    "signer-mismatch",
    "request-mismatch",
    "malformed",
    "content-invalid",
    "endpoints-changed",
    "level-not-met",
)


WAIT, FIX, STOP = "wait", "fix", "stop"


def status_fits(code: str, status: int) -> bool:
    """SB-0917: a code this version lists comes with that code's one status; any other code, with any."""
    return code not in ERROR_CODES or ERROR_CODES[code][0] == status


def error_class(code: str, status: int) -> str | None:
    """SB-0916: the class a sender acts on: the code's own when this version lists it; else by the HTTP status, a
    429 or a 503 as Wait, a 401 or a 403 as Stop and any other 4xx as Fix. None for any other status."""
    if code in ERROR_CODES:
        return ERROR_CODES[code][1]
    if status in (429, 503):
        return WAIT
    if status in (401, 403):
        return STOP
    return FIX if 400 <= status <= 499 else None
