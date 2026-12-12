"""Decide when suspicious writes from one principal add up to an attack.

The detector scores single objects, and one suspicious object is only a hint:
people upload encrypted backups and odd file types all the time. Ransomware
is different because it rewrites many objects in a short time. This module
counts suspicious writes per principal inside a sliding time window and fires
once the count reaches a set number.

Rules:

* Writes are counted per principal (the ``requester`` of the S3 event).
* Only distinct keys count. A sync tool that rewrites the same file ten times
  is one key, not ten.
* A write counts while it is younger than the window. A write that is exactly
  ``window`` old has expired.
* Events may arrive a little out of order. The clock for a principal is the
  newest timestamp seen for it, so a late event never moves time backwards.
* When the rule fires, the principal's counted writes are cleared. Another
  burst needs another ``threshold`` writes.

Everything here is plain Python and keeps its state in memory. Keeping the
state between Lambda calls is a later step.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta


@dataclass(frozen=True)
class BurstConfig:
    """How many distinct keys, inside how long a window, make a burst."""

    threshold: int = 10
    window: timedelta = timedelta(seconds=60)

    def __post_init__(self) -> None:
        if self.threshold < 1:
            raise ValueError("threshold must be at least 1")
        if self.window <= timedelta(0):
            raise ValueError("window must be longer than zero")


@dataclass(frozen=True)
class Burst:
    """A principal that wrote ``threshold`` suspicious objects inside the window."""

    principal: str
    keys: tuple[str, ...]
    first_seen: datetime
    last_seen: datetime

    @property
    def count(self) -> int:
        return len(self.keys)

    @property
    def duration(self) -> timedelta:
        return self.last_seen - self.first_seen


@dataclass
class _PrincipalWindow:
    # key -> time of the newest suspicious write to that key
    writes: dict[str, datetime] = field(default_factory=dict)
    clock: datetime | None = None

    def expire(self, now: datetime, window: timedelta) -> None:
        cutoff = now - window
        self.writes = {k: t for k, t in self.writes.items() if t > cutoff}


class BurstDetector:
    """Count suspicious writes per principal and report a burst.

    Typical use::

        detector = BurstDetector(BurstConfig(threshold=10, window=timedelta(minutes=1)))
        burst = detector.record(event.requester, event.key, event.time)
        if burst is not None:
            start_incident(burst)
    """

    def __init__(self, config: BurstConfig | None = None) -> None:
        self.config = config or BurstConfig()
        self._windows: dict[str, _PrincipalWindow] = {}

    def record(self, principal: str, key: str, at: datetime) -> Burst | None:
        """Count one suspicious write. Returns a ``Burst`` when the rule fires."""
        state = self._windows.setdefault(principal, _PrincipalWindow())
        now = at if state.clock is None else max(state.clock, at)
        state.clock = now

        # A late event that is already outside the window is ignored.
        if now - at >= self.config.window:
            state.expire(now, self.config.window)
            return None

        previous = state.writes.get(key)
        if previous is None or at > previous:
            state.writes[key] = at
        state.expire(now, self.config.window)

        if len(state.writes) < self.config.threshold:
            return None

        ordered = sorted(state.writes.items(), key=lambda item: (item[1], item[0]))
        burst = Burst(
            principal=principal,
            keys=tuple(k for k, _ in ordered),
            first_seen=ordered[0][1],
            last_seen=ordered[-1][1],
        )
        state.writes.clear()
        return burst

    def record_many(self, writes: Iterable[tuple[str, str, datetime]]) -> list[Burst]:
        """Record ``(principal, key, at)`` tuples in order and return every burst."""
        bursts = []
        for principal, key, at in writes:
            burst = self.record(principal, key, at)
            if burst is not None:
                bursts.append(burst)
        return bursts

    def pending(self, principal: str, now: datetime | None = None) -> int:
        """How many distinct keys currently count towards a burst for ``principal``."""
        state = self._windows.get(principal)
        if state is None:
            return 0
        if now is not None:
            state.expire(max(now, state.clock or now), self.config.window)
        return len(state.writes)

    def expire(self, now: datetime) -> None:
        """Drop writes older than the window and forget principals with nothing left."""
        for principal in list(self._windows):
            state = self._windows[principal]
            state.expire(max(now, state.clock or now), self.config.window)
            if not state.writes:
                del self._windows[principal]

    @property
    def principals(self) -> tuple[str, ...]:
        """Principals that still have counted writes or a clock."""
        return tuple(self._windows)
