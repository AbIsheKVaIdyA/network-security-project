"""Turn one-second samples into a risk score and a move decision (Section 13).

R is high when connections, bad frames, or silent sockets jump. Pressure
can add a little, and by itself it stays under the move line. The baseline
learns only from quiet seconds, so a flood cannot teach the score that
the flood is normal. Cooldown and the six-move budget limit how often a
move actually happens.
"""

from __future__ import annotations

import math
import threading
import time
from collections import deque

from client.monitor import Sample
from common.timers import (
    BASELINE_MAX_R,
    COOLDOWN_BASE_S,
    COOLDOWN_RESET_S,
    EWMA_ALPHA,
    MAX_MOVES,
    MOVE_BUDGET_WINDOW_S,
    PRESSURE_WEIGHT,
    RISK_HITS_REQUIRED,
    RISK_TRIGGER,
    RISK_WINDOW_COUNT,
    SD_FLOOR,
    WARMUP_CONN_CAP,
    WARMUP_INVALID_CAP,
    WARMUP_S,
    WARMUP_TIMEOUT_CAP,
    Z_ONE_ABOVE,
    Z_ZERO_BELOW,
)


def anomaly(z: float) -> float:
    """0 at or below 3 standard deviations, 1 at or above 6, linear between."""
    span = Z_ONE_ABOVE - Z_ZERO_BELOW
    return min(1.0, max(0.0, (z - Z_ZERO_BELOW) / span))


class _Baseline:
    def __init__(self) -> None:
        self.mean = 0.0
        self.var = 0.0

    def deviation(self) -> float:
        return max(SD_FLOOR, math.sqrt(self.var))

    def learn(self, value: float) -> None:
        delta = value - self.mean
        self.mean += EWMA_ALPHA * delta
        self.var = (1.0 - EWMA_ALPHA) * (self.var + EWMA_ALPHA * delta * delta)


class RiskScorer:
    """R for each second, and whether 2 of the last 3 seconds crossed 0.6."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._base = {"c": _Baseline(), "i": _Baseline(), "u": _Baseline()}
        self._seen = 0
        self._recent: deque[float] = deque(maxlen=RISK_WINDOW_COUNT)
        self.last_r = 0.0

    def update(self, sample: Sample) -> float:
        with self._lock:
            self._seen += 1
            warmup = self._seen <= int(WARMUP_S)
            r_c = self._signal(sample.c, WARMUP_CONN_CAP, self._base["c"], warmup)
            r_i = self._signal(sample.i, WARMUP_INVALID_CAP, self._base["i"], warmup)
            r_u = self._signal(sample.u, WARMUP_TIMEOUT_CAP, self._base["u"], warmup)
            # Pressure adds at most 0.25, so a busy but quiet port does not move.
            score = min(1.0, max(r_c, r_i, r_u) + PRESSURE_WEIGHT * sample.p)
            if score < BASELINE_MAX_R:
                self._base["c"].learn(sample.c)
                self._base["i"].learn(sample.i)
                self._base["u"].learn(sample.u)
            self._recent.append(score)
            self.last_r = score
            return score

    def should_move(self) -> bool:
        with self._lock:
            if len(self._recent) < RISK_HITS_REQUIRED:
                return False
            hits = sum(1 for value in self._recent if value >= RISK_TRIGGER)
            return hits >= RISK_HITS_REQUIRED

    def windows(self) -> list[float]:
        with self._lock:
            return list(self._recent)

    def mean_of(self, name: str) -> float:
        with self._lock:
            return self._base[name].mean

    def _signal(self, value: int, cap: int, base: _Baseline, warmup: bool) -> float:
        # The absolute cap stays after warm-up so a shifted baseline cannot hide a flood.
        if value > cap:
            return 1.0
        if warmup:
            return 0.0
        z = (value - base.mean) / base.deviation()
        return anomaly(z)


class MoveBudget:
    """Cooldown that doubles, and at most 6 risk moves in 5 minutes.

    A wanted move that is not allowed tightens the accept cap. The cap
    returns to its start after 5 minutes with no risk move.
    """

    def __init__(self, clock=time.monotonic) -> None:
        self._clock = clock
        self.cooldown = COOLDOWN_BASE_S
        self.cooldown_until = 0.0
        self.last_move: float | None = None
        self.move_times: deque[float] = deque()
        self.tightened = False
        self.accept_cap = WARMUP_CONN_CAP

    def permit(self) -> bool:
        now = self._clock()
        if self.last_move is not None and now - self.last_move >= COOLDOWN_RESET_S:
            self.cooldown = COOLDOWN_BASE_S
            self.accept_cap = WARMUP_CONN_CAP
            self.tightened = False
        self.move_times = deque(stamp for stamp in self.move_times if now - stamp < MOVE_BUDGET_WINDOW_S)
        blocked = now < self.cooldown_until or len(self.move_times) >= MAX_MOVES
        if blocked:
            self.tightened = True
            self.accept_cap = max(1, self.accept_cap // 2)
            return False
        return True

    def mark(self) -> None:
        """A risk move started. The next one waits, and the wait doubles."""
        now = self._clock()
        self.move_times.append(now)
        self.cooldown_until = now + self.cooldown
        self.cooldown *= 2
        self.last_move = now
        self.tightened = False
