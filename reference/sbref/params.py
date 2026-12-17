"""The parameters of core 0.0, as the tables of section 14 give them."""

SPEC_CORE = "0.0"

# Parameter ID -> (number, unit), exactly as the table writes them.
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
    "P-47": (14, "days"),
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
    "P-48": (2048, "kB"),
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
    "P-49": (500, "flights"),
    "P-50": (100, "vertices"),
    "P-51": (200, "characters"),
    "P-52": (4, "contacts"),
}

_HOUR_S = 3600
_MINUTE_S = 60
_KB = 1000

CLOCK_WINDOW_S: int = int(PARAMETERS["P-01"][0])
REQUEST_LIFETIME_S: int = int(PARAMETERS["P-04"][0])
REPLAY_WINDOW_S: int = int(PARAMETERS["P-05"][0])
CRL_GRACE_S: int = int(PARAMETERS["P-08"][0]) * _HOUR_S
MAX_CREDENTIALS: int = int(PARAMETERS["P-17"][0])
LEASE_S: int = int(PARAMETERS["P-18"][0]) * _HOUR_S
MAX_ENDPOINTS: int = int(PARAMETERS["P-20"][0])
CHECK_IN_INTERVAL_S: int = _MINUTE_S // int(PARAMETERS["P-21"][0])
SMALL_BODY_BYTES: int = int(PARAMETERS["P-23"][0]) * _KB
FAULT_REPORT_INTERVAL_S: int = _MINUTE_S // int(PARAMETERS["P-41"][0])
QUERY_BODY_BYTES: int = int(PARAMETERS["P-48"][0]) * _KB
MAX_REGIONS: int = int(PARAMETERS["P-24"][0])
MAX_VERTICES: int = int(PARAMETERS["P-25"][0])
MAX_IDS: int = int(PARAMETERS["P-26"][0])
MAX_FLIGHTS: int = int(PARAMETERS["P-27"][0])
TOLERANCE_NM: float = float(PARAMETERS["P-30"][0])
POLL_FLOOR_S: int = int(PARAMETERS["P-32"][0])
