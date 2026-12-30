"""Keep burst state in DynamoDB so that it survives between Lambda calls.

A Lambda execution environment can be frozen, recycled or run side by side
with others, so the in-memory ``BurstDetector`` loses counts as soon as more
than one environment handles events. ``DynamoBurstStore`` applies the same
rules (``burst.PrincipalWindow.record``) to state kept in a DynamoDB table.

The table has one item per principal:

* ``principal`` (string) is the partition key.
* ``writes`` is a map from object key to the time of its newest suspicious
  write, stored as an ISO 8601 string in UTC.
* ``clock`` is the newest event time seen for the principal.
* ``version`` is a counter that goes up by one on every save.
* ``expires_at`` is a Unix time in seconds, used as the table's TTL attribute.

Concurrency: every call reads the item with a consistent read, applies the
rule, and writes the item back on the condition that ``version`` has not
changed (or that the item still does not exist). If another call saved in the
meantime, the write fails, and the call reads again and retries. Two calls can
therefore never both count the same window, and a burst is returned to exactly
one of them.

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

import math
import random
import time
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

import boto3
from botocore.exceptions import ClientError

from ransom_rewind.burst import Burst, BurstConfig, PrincipalWindow, require_aware

DEFAULT_TTL_MARGIN = timedelta(hours=1)
DEFAULT_MAX_ATTEMPTS = 20
RETRY_BASE_SECONDS = 0.01
RETRY_MAX_SECONDS = 0.5


class DynamoDBClient(Protocol):
    """The two calls the store makes on a boto3 DynamoDB client."""

    def get_item(self, **kwargs: Any) -> dict[str, Any]: ...

    def put_item(self, **kwargs: Any) -> dict[str, Any]: ...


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

    def record(self, principal: str, key: str, at: datetime) -> Burst | None:
        """Count one suspicious write. Returns a ``Burst`` when the rule fires.

        Raises ``BurstStateConflict`` if the item changed under every attempt.
        """
        require_aware(at)
        for attempt in range(self.max_attempts):
            state, version = self._load(principal)
            before = (dict(state.writes), state.clock)
            burst = state.record(principal, key, at, self.config)
            if burst is None and (state.writes, state.clock) == before:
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
        return PrincipalWindow(writes=writes, clock=clock), int(item["version"]["N"])

    def _save(self, principal: str, state: PrincipalWindow, version: int | None) -> bool:
        """Write the item if nobody else did since it was read. Returns False on a race."""
        assert state.clock is not None  # record() always sets the clock
        item = {
            "principal": {"S": principal},
            "writes": {"M": {k: {"S": _to_text(t)} for k, t in state.writes.items()}},
            "clock": {"S": _to_text(state.clock)},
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
        try:
            self.client.put_item(**params)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                return False
            raise
        return True
