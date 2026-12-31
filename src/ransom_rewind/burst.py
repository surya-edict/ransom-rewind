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
* Times must carry a time zone. Comparing a naive time with an aware one
  fails, and S3 event times always have one.

Everything here is plain Python and keeps its state in memory.
``burst_store.DynamoBurstStore`` applies the same rules with the state kept in
DynamoDB, so that it survives between Lambda calls.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from threading import RLock


def require_aware(value: datetime) -> None:
    """Raise ``ValueError`` if ``value`` has no time zone."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"time {value.isoformat()} has no time zone")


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
    versions: tuple[tuple[str, str], ...] = ()

    @property
    def count(self) -> int:
        return len(self.keys)

    @property
    def duration(self) -> timedelta:
        return self.last_seen - self.first_seen


@dataclass(frozen=True)
class EventReceipt:
    event_id: str
    key: str
    burst: Burst | None


@dataclass(frozen=True)
class EventRecording:
    receipt: EventReceipt
    replayed: bool


RECEIPT_RETENTION = timedelta(days=15)


@dataclass
class PrincipalWindow:
    """The counted writes and the clock of one principal.

    ``BurstDetector`` keeps one of these per principal in memory. The DynamoDB
    store in ``burst_store`` loads one from a table item, calls ``record`` and
    saves it back, so both follow exactly the same rules.
    """

    # key -> time of the newest suspicious write to that key
    writes: dict[str, datetime] = field(default_factory=dict)
    clock: datetime | None = None
    write_versions: dict[str, str] = field(default_factory=dict)

    def expire(self, now: datetime, window: timedelta) -> None:
        cutoff = now - window
        self.writes = {k: t for k, t in self.writes.items() if t > cutoff}
        self.write_versions = {k: v for k, v in self.write_versions.items() if k in self.writes}

    def record(
        self,
        principal: str,
        key: str,
        at: datetime,
        config: BurstConfig,
        *,
        version_id: str | None = None,
    ) -> Burst | None:
        """Count one suspicious write. Returns a ``Burst`` when the rule fires."""
        require_aware(at)
        now = at if self.clock is None else max(self.clock, at)
        self.clock = now

        # A late event that is already outside the window is ignored.
        if now - at >= config.window:
            self.expire(now, config.window)
            return None

        previous = self.writes.get(key)
        if previous is None or at > previous:
            self.writes[key] = at
            if version_id is None:
                self.write_versions.pop(key, None)
            else:
                self.write_versions[key] = version_id
        self.expire(now, config.window)

        if len(self.writes) < config.threshold:
            return None

        ordered = sorted(self.writes.items(), key=lambda item: (item[1], item[0]))
        burst = Burst(
            principal=principal,
            keys=tuple(k for k, _ in ordered),
            first_seen=ordered[0][1],
            last_seen=ordered[-1][1],
            versions=tuple(
                (k, self.write_versions[k]) for k, _ in ordered if k in self.write_versions
            ),
        )
        self.writes.clear()
        self.write_versions.clear()
        return burst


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
        self._windows: dict[str, PrincipalWindow] = {}
        self._receipts: dict[tuple[str, str], tuple[datetime, EventReceipt]] = {}
        self._lock = RLock()

    def record(
        self,
        principal: str,
        key: str,
        at: datetime,
        *,
        event_id: str | None = None,
        version_id: str | None = None,
    ) -> Burst | None:
        """Count one suspicious write. Returns a ``Burst`` when the rule fires."""
        require_aware(at)
        if event_id is not None:
            return self.record_event(
                principal, key, at, event_id, event_id, version_id=version_id
            ).receipt.burst
        with self._lock:
            state = self._windows.setdefault(principal, PrincipalWindow())
            return state.record(principal, key, at, self.config, version_id=version_id)

    def lookup_event(self, principal: str, event_token: str) -> EventReceipt | None:
        with self._lock:
            entry = self._receipts.get((principal, event_token))
            if entry is None:
                return None
            if entry[0] <= datetime.now(UTC):
                del self._receipts[(principal, event_token)]
                return None
            return entry[1]

    def record_event(
        self,
        principal: str,
        key: str,
        at: datetime,
        event_token: str,
        event_id: str,
        *,
        version_id: str | None = None,
    ) -> EventRecording:
        with self._lock:
            existing = self.lookup_event(principal, event_token)
            if existing is not None:
                return EventRecording(existing, True)
            burst = self.record(principal, key, at, version_id=version_id)
            receipt = EventReceipt(event_id, key, burst)
            now = datetime.now(UTC)
            if len(self._receipts) >= 10000:
                self._receipts = {k: v for k, v in self._receipts.items() if v[0] > now}
                if len(self._receipts) >= 10000:
                    del self._receipts[next(iter(self._receipts))]
            self._receipts[(principal, event_token)] = (now + RECEIPT_RETENTION, receipt)
            return EventRecording(receipt, False)

    def record_many(self, writes: Iterable[tuple[str, str, datetime]]) -> list[Burst]:
        """Record ``(principal, key, at)`` tuples in order and return every burst."""
        bursts: list[Burst] = []
        for principal, key, at in writes:
            burst = self.record(principal, key, at)
            if burst is not None:
                bursts.append(burst)
        return bursts

    def pending(self, principal: str, now: datetime | None = None) -> int:
        """How many distinct keys currently count towards a burst for ``principal``."""
        if now is not None:
            require_aware(now)
        state = self._windows.get(principal)
        if state is None:
            return 0
        if now is not None:
            state.expire(max(now, state.clock or now), self.config.window)
        return len(state.writes)

    def expire(self, now: datetime) -> None:
        """Drop writes older than the window and forget principals with nothing left."""
        require_aware(now)
        for principal in list(self._windows):
            state = self._windows[principal]
            state.expire(max(now, state.clock or now), self.config.window)
            if not state.writes:
                del self._windows[principal]

    @property
    def principals(self) -> tuple[str, ...]:
        """Principals that still have counted writes or a clock."""
        return tuple(self._windows)
