"""Keep burst state in DynamoDB so that it survives between Lambda calls.

A Lambda execution environment can be frozen, recycled or run side by side
with others, so the in-memory ``BurstDetector`` loses counts as soon as more
than one environment handles events. ``DynamoBurstStore`` applies the same
rules (``burst.PrincipalWindow.record``) to state kept in a DynamoDB table.

The table keeps a state item per principal, plus one receipt per counted event:

* ``principal`` (string) is the partition key.
* ``writes`` is a map from object key to the time of its newest suspicious
  write, stored as an ISO 8601 string in UTC.
* ``write_versions`` maps counted keys to their known suspicious S3 version IDs.
* ``clock`` is the newest event time seen for the principal.
* ``version`` is a counter that goes up by one on every save.
* ``expires_at`` is a Unix time in seconds, used as the table's TTL attribute.

Concurrency: every call reads the item with a consistent read, applies the
rule, and writes the item back on the condition that ``version`` has not
changed (or that the item still does not exist). If another call saved in the
meantime, the write fails, and the call reads again and retries. Two calls can
therefore never both count the same window. Event-aware calls write the
principal state and a conditional receipt in one transaction. The receipt has
a hashed event identity as its partition key, records the original triggering
event and any fired burst, and can be replayed without counting the write twice.
Receipts use a separate 15-day TTL measured from processing time, with eventual
deletion by DynamoDB.

Expiry: writes older than the window are dropped by the rule itself whenever
the item is touched. ``expires_at`` is set to the end of the window plus a
margin, so DynamoDB deletes the items of principals that went quiet. TTL
deletion can lag, so an expired item may still be read; that is harmless,
because the rule ignores writes outside the window.

The map holds at most ``threshold`` keys, because the rule clears it when it
fires. With the default threshold of 10 the item stays far below the 400 KB
item limit even with the longest S3 keys.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import time
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

import boto3
from botocore.exceptions import ClientError, ConnectionError, HTTPClientError

from ransom_rewind.burst import (
    RECEIPT_RETENTION,
    Burst,
    BurstConfig,
    EventReceipt,
    EventRecording,
    PrincipalWindow,
    require_aware,
)

DEFAULT_TTL_MARGIN = timedelta(hours=1)
DEFAULT_MAX_ATTEMPTS = 20
RETRY_BASE_SECONDS = 0.01
RETRY_MAX_SECONDS = 0.5


class DynamoDBClient(Protocol):
    """The calls the store makes on a boto3 DynamoDB client."""

    def get_item(self, **kwargs: Any) -> dict[str, Any]: ...

    def put_item(self, **kwargs: Any) -> dict[str, Any]: ...

    def transact_write_items(self, **kwargs: Any) -> dict[str, Any]: ...


class BurstStateConflict(Exception):
    """Other calls kept changing the principal's item; the write never went through."""


def _to_text(value: datetime) -> str:
    return value.astimezone(UTC).isoformat()


def _from_text(value: str) -> datetime:
    return datetime.fromisoformat(value)


class DynamoBurstStore:
    """The burst rule with its state in a DynamoDB table.

    Typical use in the handler::

        store = DynamoBurstStore(os.environ["BURST_TABLE"])
        burst = store.record(event.requester, event.key, event.time)
        if burst is not None:
            start_incident(burst)
    """

    def __init__(
        self,
        table_name: str,
        client: DynamoDBClient | None = None,
        config: BurstConfig | None = None,
        ttl_margin: timedelta = DEFAULT_TTL_MARGIN,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    ) -> None:
        if ttl_margin < timedelta(0):
            raise ValueError("ttl_margin must not be negative")
        if max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        self.table_name = table_name
        self.client: DynamoDBClient = client if client is not None else boto3.client("dynamodb")
        self.config = config or BurstConfig()
        self.ttl_margin = ttl_margin
        self.max_attempts = max_attempts

    def record(
        self,
        principal: str,
        key: str,
        at: datetime,
        *,
        event_id: str | None = None,
        version_id: str | None = None,
    ) -> Burst | None:
        """Count one suspicious write. Returns a ``Burst`` when the rule fires.

        Raises ``BurstStateConflict`` if the item changed under every attempt.
        """
        if event_id is not None:
            return self.record_event(
                principal, key, at, event_id, event_id, version_id=version_id
            ).receipt.burst
        require_aware(at)
        for attempt in range(self.max_attempts):
            state, version = self._load(principal)
            before = (dict(state.writes), state.clock, dict(state.write_versions))
            burst = state.record(principal, key, at, self.config, version_id=version_id)
            if burst is None and (state.writes, state.clock, state.write_versions) == before:
                # A late write outside the window: nothing to save.
                return None
            if self._save(principal, state, version):
                return burst
            if attempt + 1 < self.max_attempts:
                # Spread out concurrent writers instead of letting them collide again.
                ceiling = min(RETRY_MAX_SECONDS, RETRY_BASE_SECONDS * (2 ** min(attempt, 10)))
                time.sleep(random.uniform(ceiling / 2, ceiling))
        raise BurstStateConflict(
            f"burst state for {principal!r} changed {self.max_attempts} times in a row"
        )

    @staticmethod
    def _receipt_key(principal: str, event_token: str) -> str:
        if principal.startswith("#event#"):
            raise ValueError("principal uses reserved receipt namespace")
        if not event_token:
            raise ValueError("event token must be nonempty")
        digest = hashlib.sha256(json.dumps([principal, event_token]).encode()).hexdigest()
        return "#event#" + digest

    def lookup_event(self, principal: str, event_token: str) -> EventReceipt | None:
        raw = self.client.get_item(
            TableName=self.table_name,
            Key={"principal": {"S": self._receipt_key(principal, event_token)}},
            ConsistentRead=True,
        ).get("Item")
        if raw is None:
            return None
        burst = None
        if "burst" in raw:
            data = json.loads(raw["burst"]["S"])
            burst = Burst(
                principal,
                tuple(data["keys"]),
                _from_text(data["first_seen"]),
                _from_text(data["last_seen"]),
                tuple((k, v) for k, v in data["versions"]),
            )
        return EventReceipt(raw["event_id"]["S"], raw["key"]["S"], burst)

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
        """Atomically save the new state and the event's result before returning."""
        require_aware(at)
        if not event_id:
            raise ValueError("event ID must be nonempty")
        for attempt in range(self.max_attempts):
            receipt = self.lookup_event(principal, event_token)
            if receipt is not None:
                return EventRecording(receipt, True)
            state, version = self._load(principal)
            burst = state.record(principal, key, at, self.config, version_id=version_id)
            receipt = EventReceipt(event_id, key, burst)
            raw = {
                "principal": {"S": self._receipt_key(principal, event_token)},
                "event_id": {"S": event_id},
                "key": {"S": key},
                "expires_at": {
                    "N": str(math.ceil((datetime.now(UTC) + RECEIPT_RETENTION).timestamp()))
                },
            }
            if burst is not None:
                raw["burst"] = {
                    "S": json.dumps(
                        {
                            "keys": burst.keys,
                            "first_seen": _to_text(burst.first_seen),
                            "last_seen": _to_text(burst.last_seen),
                            "versions": burst.versions,
                        }
                    )
                }
            try:
                self.client.transact_write_items(
                    TransactItems=[
                        {"Put": self._save_params(principal, state, version)},
                        {
                            "Put": {
                                "TableName": self.table_name,
                                "Item": raw,
                                "ConditionExpression": "attribute_not_exists(principal)",
                            }
                        },
                    ]
                )
                return EventRecording(receipt, False)
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code")
                if code == "TransactionCanceledException":
                    reasons = exc.response.get("CancellationReasons", [])
                    if reasons and any(
                        r.get("Code")
                        not in {
                            "None",
                            "ConditionalCheckFailed",
                            "TransactionConflict",
                            "ProvisionedThroughputExceeded",
                            "ThrottlingError",
                        }
                        for r in reasons
                    ):
                        raise
                elif code not in {
                    "TransactionConflictException",
                    "TransactionInProgressException",
                    "InternalServerError",
                    "RequestLimitExceeded",
                    "ProvisionedThroughputExceededException",
                    "ThrottlingException",
                }:
                    raise
            except (ConnectionError, HTTPClientError):
                # The service may already have committed. Check the receipt before trying again.
                pass
            if attempt + 1 < self.max_attempts:
                ceiling = min(RETRY_MAX_SECONDS, RETRY_BASE_SECONDS * (2 ** min(attempt, 10)))
                time.sleep(random.uniform(ceiling / 2, ceiling))
        receipt = self.lookup_event(principal, event_token)
        if receipt is not None:
            return EventRecording(receipt, True)
        raise BurstStateConflict(
            f"burst state for {principal!r} changed {self.max_attempts} times in a row"
        )

    def pending(self, principal: str, now: datetime | None = None) -> int:
        """How many distinct keys currently count towards a burst for ``principal``."""
        if now is not None:
            require_aware(now)
        state, version = self._load(principal)
        if version is None:
            return 0
        if now is not None:
            state.expire(max(now, state.clock or now), self.config.window)
        return len(state.writes)

    def expires_at(self, clock: datetime) -> int:
        """The TTL value saved with an item whose newest event is at ``clock``."""
        end = clock + self.config.window + self.ttl_margin
        return math.ceil(end.timestamp())

    def _load(self, principal: str) -> tuple[PrincipalWindow, int | None]:
        if principal.startswith("#event#"):
            raise ValueError("principal uses reserved receipt namespace")
        response = self.client.get_item(
            TableName=self.table_name,
            Key={"principal": {"S": principal}},
            ConsistentRead=True,
        )
        item = response.get("Item")
        if item is None:
            return PrincipalWindow(), None
        writes = {k: _from_text(v["S"]) for k, v in item.get("writes", {}).get("M", {}).items()}
        clock = _from_text(item["clock"]["S"]) if "clock" in item else None
        versions = {k: v["S"] for k, v in item.get("write_versions", {}).get("M", {}).items()}
        return PrincipalWindow(writes=writes, clock=clock, write_versions=versions), int(
            item["version"]["N"]
        )

    def _save(self, principal: str, state: PrincipalWindow, version: int | None) -> bool:
        """Write the item if nobody else did since it was read. Returns False on a race."""
        params = self._save_params(principal, state, version)
        try:
            self.client.put_item(**params)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                return False
            raise
        return True

    def _save_params(
        self, principal: str, state: PrincipalWindow, version: int | None
    ) -> dict[str, Any]:
        assert state.clock is not None  # record() always sets the clock
        item = {
            "principal": {"S": principal},
            "writes": {"M": {k: {"S": _to_text(t)} for k, t in state.writes.items()}},
            "clock": {"S": _to_text(state.clock)},
            "write_versions": {"M": {k: {"S": v} for k, v in state.write_versions.items()}},
            "version": {"N": str(0 if version is None else version + 1)},
            "expires_at": {"N": str(self.expires_at(state.clock))},
        }
        params: dict[str, Any] = {"TableName": self.table_name, "Item": item}
        if version is None:
            params["ConditionExpression"] = "attribute_not_exists(principal)"
        else:
            params["ConditionExpression"] = "#v = :expected"
            params["ExpressionAttributeNames"] = {"#v": "version"}
            params["ExpressionAttributeValues"] = {":expected": {"N": str(version)}}
        return params
