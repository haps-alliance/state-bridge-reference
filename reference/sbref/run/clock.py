"""The clock and the random source: the only places the runtime reads the time (SB-0836)."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Protocol

Uniform = Callable[[float, float], float]  # a uniform random number in [low, high], injected like the clock


class Clock(Protocol):
    """A synchronised clock, in seconds since 1970 (UTC)."""

    def now(self) -> float:
        """The time now."""
        ...


class SystemClock:
    """The machine's clock."""

    def now(self) -> float:
        return time.time()
