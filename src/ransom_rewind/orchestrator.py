"""Plain-Python orchestration: detect, contain, and roll back in one call.

This module ties the existing stages together without requiring Step Functions
or any external coordinator:

1. **Detect** (``ransom_rewind.handler.handle``): parse the EventBridge
   "Object Created" event, read the first bytes of the object, score them, and
   record suspicious writes in the burst store. If no incident is raised, stop
   here.
2. **Contain** (``ransom_rewind.containment.contain_incident``): add a bucket
   policy ``Deny`` statement for the offending principal on every affected
   bucket before any object versions are restored.
3. **Roll back** (``ransom_rewind.rollback.restore_keys``): for each affected
   bucket, restore every affected key to its newest clean version written
   before ``incident.started_at``.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol

from ransom_rewind.containment import (
    DEFAULT_DENY_ACTIONS,
    ContainmentResult,
    contain_incident,
)
from ransom_rewind.detector import DetectorConfig
from ransom_rewind.handler import BurstRecorder, ScoredObject, handle
from ransom_rewind.incident import Incident
from ransom_rewind.rollback import (
    BatchRestoreReport,
    RestoreProgress,
    RetryPolicy,
    S3RollbackClient,
    restore_keys,
)

logger = logging.getLogger(__name__)


class S3OrchestratorClient(S3RollbackClient, Protocol):
    """The boto3 S3 calls used across detection, containment, and rollback."""

    def get_bucket_policy(self, **kwargs: Any) -> dict[str, Any]: ...

    def put_bucket_policy(self, **kwargs: Any) -> dict[str, Any]: ...

    def delete_bucket_policy(self, **kwargs: Any) -> dict[str, Any]: ...


class ResponseStatus(StrEnum):
    """Top-level outcome of running the orchestration pipeline."""

    NO_INCIDENT = "no_incident"
    RESPONDED = "responded"
    PARTIAL = "partial"


@dataclass(frozen=True)
class OrchestratorConfig:
    """Settings forwarded to detection, containment, and rollback."""

    detector: DetectorConfig = field(default_factory=DetectorConfig)
    deny_actions: tuple[str, ...] = DEFAULT_DENY_ACTIONS
    partition: str = "aws"
    retry: RetryPolicy = field(default_factory=RetryPolicy)
    page_size: int | None = None


@dataclass(frozen=True)
class IncidentResponse:
    """Outcome of containing and rolling back a raised incident."""

    incident: Incident
    containment: tuple[ContainmentResult, ...]
    rollback: tuple[BatchRestoreReport, ...]
    duration_seconds: float

    @property
    def restored_count(self) -> int:
        return sum(report.restored for report in self.rollback)

    @property
    def failed_count(self) -> int:
        return sum(report.failed for report in self.rollback)

    @property
    def unresolved_count(self) -> int:
        return sum(report.unresolved for report in self.rollback)

    @property
    def all_succeeded(self) -> bool:
        return self.failed_count == 0 and self.unresolved_count == 0

    @property
    def status(self) -> ResponseStatus:
        return ResponseStatus.RESPONDED if self.all_succeeded else ResponseStatus.PARTIAL

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": str(self.status),
            "incident": self.incident.to_dict(),
            "containment": [result.to_dict() for result in self.containment],
            "rollback": [report.to_dict() for report in self.rollback],
            "restored_count": self.restored_count,
            "failed_count": self.failed_count,
            "unresolved_count": self.unresolved_count,
            "all_succeeded": self.all_succeeded,
            "duration_seconds": round(self.duration_seconds, 6),
        }


@dataclass(frozen=True)
class OrchestrationResult:
    """Outcome of running detect, contain, and roll back for one S3 event."""

    status: ResponseStatus
    detection: ScoredObject
    incident: Incident | None = None
    containment: tuple[ContainmentResult, ...] = ()
    rollback: tuple[BatchRestoreReport, ...] = ()
    duration_seconds: float = 0.0

    @property
    def incident_raised(self) -> bool:
        return self.incident is not None

    @property
    def restored_count(self) -> int:
        return sum(report.restored for report in self.rollback)

    @property
    def failed_count(self) -> int:
        return sum(report.failed for report in self.rollback)

    @property
    def unresolved_count(self) -> int:
        return sum(report.unresolved for report in self.rollback)

    @property
    def all_succeeded(self) -> bool:
        return self.failed_count == 0 and self.unresolved_count == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": str(self.status),
            "incident_raised": self.incident_raised,
            "detection": self.detection.to_dict(),
            "incident": self.incident.to_dict() if self.incident is not None else None,
            "containment": [result.to_dict() for result in self.containment],
            "rollback": [report.to_dict() for report in self.rollback],
            "restored_count": self.restored_count,
            "failed_count": self.failed_count,
            "unresolved_count": self.unresolved_count,
            "all_succeeded": self.all_succeeded,
            "duration_seconds": round(self.duration_seconds, 6),
        }


def _keys_for_bucket(incident: Incident, bucket: str) -> list[str]:
    return [ref.key for ref in incident.objects if ref.bucket == bucket]


def respond_to_incident(
    incident: Incident,
    s3: S3OrchestratorClient,
    *,
    config: OrchestratorConfig | None = None,
    sleep: Callable[[float], None] = time.sleep,
    on_progress: Callable[[RestoreProgress], None] | None = None,
) -> IncidentResponse:
    """Contain ``incident`` and roll back every affected key across its buckets.

    Containment always runs before rollback so the offending principal is
    blocked before clean versions are written back.
    """
    cfg = config or OrchestratorConfig()
    start = time.monotonic()

    containment = contain_incident(
        s3,
        incident,
        actions=cfg.deny_actions,
        partition=cfg.partition,
    )

    reports: list[BatchRestoreReport] = []
    for bucket in incident.buckets:
        keys = _keys_for_bucket(incident, bucket)
        report = restore_keys(
            s3,
            bucket,
            keys,
            incident.started_at,
            config=cfg.detector,
            page_size=cfg.page_size,
            retry=cfg.retry,
            sleep=sleep,
            on_progress=on_progress,
            expected_versions={
                ref.key: ref.version_id
                for ref in incident.objects
                if ref.bucket == bucket and ref.version_id is not None
            },
        )
        reports.append(report)

    duration = max(0.0, time.monotonic() - start)
    response = IncidentResponse(
        incident=incident,
        containment=containment,
        rollback=tuple(reports),
        duration_seconds=duration,
    )
    if response.all_succeeded:
        logger.info(
            "Responded to incident %s: contained %d bucket(s), restored %d key(s)",
            incident.incident_id,
            len(containment),
            response.restored_count,
        )
    else:
        logger.warning(
            "Partially responded to incident %s: restored %d key(s), %d failed, %d unresolved",
            incident.incident_id,
            response.restored_count,
            response.failed_count,
            response.unresolved_count,
        )
    return response


def process_event(
    event: Mapping[str, Any],
    s3: S3OrchestratorClient,
    burst: BurstRecorder,
    *,
    config: OrchestratorConfig | None = None,
    sleep: Callable[[float], None] = time.sleep,
    on_progress: Callable[[RestoreProgress], None] | None = None,
) -> OrchestrationResult:
    """Run detect, contain, and roll back for one EventBridge S3 event.

    When the event is clean, ignored, skipped, or suspicious but below the
    burst threshold, no containment or rollback runs and the returned status
    is ``ResponseStatus.NO_INCIDENT``. When the burst rule fires, the writer
    is blocked on every affected bucket and all affected keys are rolled back
    to their last clean version before ``incident.started_at``.
    """
    cfg = config or OrchestratorConfig()
    start = time.monotonic()

    detection = handle(event, s3, config=cfg.detector, burst=burst)
    if detection.incident is None:
        return OrchestrationResult(
            status=ResponseStatus.NO_INCIDENT,
            detection=detection,
            duration_seconds=max(0.0, time.monotonic() - start),
        )

    response = respond_to_incident(
        detection.incident,
        s3,
        config=cfg,
        sleep=sleep,
        on_progress=on_progress,
    )
    return OrchestrationResult(
        status=response.status,
        detection=detection,
        incident=detection.incident,
        containment=response.containment,
        rollback=response.rollback,
        duration_seconds=max(0.0, time.monotonic() - start),
    )
