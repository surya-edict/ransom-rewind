"""Turn a burst into an incident that the response steps can act on.

When the burst rule fires, the handler wraps the ``Burst`` in an ``Incident``
and returns it in its result. Containment needs the principal and the buckets,
and rollback needs the affected objects and the time the attack started, so
the incident carries exactly those, plus enough context to trace it back to the
event that fired the rule.

Objects are counted by the burst rule as ``bucket/key`` references, so a
principal that encrypts files in two buckets is still one attack, and the
incident still says which bucket each key lives in. Bucket names cannot contain
``/``, so the first ``/`` always separates the bucket from the key.

The incident id is derived from the principal, the start time and the affected
objects. The same burst always gets the same id, which makes it safe to use as
a Step Functions execution name: a duplicate start is rejected instead of
running the response twice.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

from ransom_rewind.burst import Burst

INCIDENT_ID_PREFIX = "inc-"
_ID_HEX_LENGTH = 20


@dataclass(frozen=True, order=True)
class ObjectRef:
    """One object in a bucket."""

    bucket: str
    key: str
    version_id: str | None = field(default=None, compare=False)

    def __post_init__(self) -> None:
        if not self.bucket or "/" in self.bucket:
            raise ValueError(f"bad bucket name {self.bucket!r}")
        if not self.key:
            raise ValueError("object key must not be empty")

    def __str__(self) -> str:
        return f"{self.bucket}/{self.key}"

    @classmethod
    def parse(cls, value: str) -> ObjectRef:
        """``"bucket/a/b.pdf"`` -> ``ObjectRef("bucket", "a/b.pdf")``."""
        bucket, sep, key = value.partition("/")
        if not sep:
            raise ValueError(f"object reference {value!r} has no '/'")
        return cls(bucket, key)


def _utc_text(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def incident_id(principal: str, started_at: datetime, objects: tuple[ObjectRef, ...]) -> str:
    """A stable id for a burst: the same inputs always give the same id."""
    digest = hashlib.sha256()
    digest.update(principal.encode())
    digest.update(b"\n")
    digest.update(_utc_text(started_at).encode())
    for ref in sorted(objects):
        digest.update(b"\n")
        digest.update(str(ref).encode())
    versions = [(str(ref), ref.version_id) for ref in sorted(objects) if ref.version_id is not None]
    if versions:
        digest.update(b"\0")
        digest.update(json.dumps(versions, ensure_ascii=True).encode())
    return INCIDENT_ID_PREFIX + digest.hexdigest()[:_ID_HEX_LENGTH]


@dataclass(frozen=True)
class Incident:
    """A principal that wrote enough suspicious objects to count as an attack.

    ``objects`` are in the order the writes happened. ``started_at`` is the time
    of the first counted write; rollback looks for versions written before it.
    """

    incident_id: str
    principal: str
    objects: tuple[ObjectRef, ...]
    started_at: datetime
    last_write_at: datetime
    account: str
    region: str
    trigger_event_id: str

    @property
    def buckets(self) -> tuple[str, ...]:
        return tuple(sorted({ref.bucket for ref in self.objects}))

    @property
    def keys(self) -> tuple[str, ...]:
        return tuple(ref.key for ref in self.objects)

    def to_dict(self) -> dict[str, Any]:
        """A JSON-ready payload for the logs and, later, the state machine."""
        return {
            "incident_id": self.incident_id,
            "principal": self.principal,
            "account": self.account,
            "region": self.region,
            "buckets": list(self.buckets),
            "object_count": len(self.objects),
            "objects": [
                {
                    "bucket": ref.bucket,
                    "key": ref.key,
                    **({"version_id": ref.version_id} if ref.version_id is not None else {}),
                }
                for ref in self.objects
            ],
            "started_at": _utc_text(self.started_at),
            "last_write_at": _utc_text(self.last_write_at),
            "trigger_event_id": self.trigger_event_id,
        }


def incident_from_burst(
    burst: Burst, *, account: str, region: str, trigger_event_id: str
) -> Incident:
    """Build an incident from a burst whose keys are ``bucket/key`` references."""
    versions = dict(burst.versions)
    objects = tuple(
        replace(ObjectRef.parse(ref), version_id=versions.get(ref)) for ref in burst.keys
    )
    return Incident(
        incident_id=incident_id(burst.principal, burst.first_seen, objects),
        principal=burst.principal,
        objects=objects,
        started_at=burst.first_seen,
        last_write_at=burst.last_seen,
        account=account,
        region=region,
        trigger_event_id=trigger_event_id,
    )
