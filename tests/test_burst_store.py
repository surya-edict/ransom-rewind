import random
from datetime import UTC, datetime, timedelta, timezone

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from ransom_rewind import burst_store
from ransom_rewind.burst import BurstConfig, BurstDetector
from ransom_rewind.burst_store import BurstStateConflict, DynamoBurstStore

TABLE = "rr-burst-state"
T0 = datetime(2026, 12, 14, 10, 0, 0, tzinfo=UTC)


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


@pytest.fixture
def ddb(monkeypatch):
    for name, value in {
        "AWS_ACCESS_KEY_ID": "test",
        "AWS_SECRET_ACCESS_KEY": "test",
        "AWS_DEFAULT_REGION": "us-east-1",
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("AWS_ENDPOINT_URL", raising=False)
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=TABLE,
            KeySchema=[{"AttributeName": "principal", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "principal", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        client.update_time_to_live(
            TableName=TABLE,
            TimeToLiveSpecification={"Enabled": True, "AttributeName": "expires_at"},
        )
        yield client


def store(client, threshold: int = 3, window: float = 60, **kwargs) -> DynamoBurstStore:
    config = BurstConfig(threshold=threshold, window=timedelta(seconds=window))
    return DynamoBurstStore(TABLE, client=client, config=config, **kwargs)


def item(client, principal: str) -> dict | None:
    return client.get_item(TableName=TABLE, Key={"principal": {"S": principal}}).get("Item")


# --- the rule, with state in the table ---


def test_fires_when_count_reaches_threshold(ddb):
    s = store(ddb, threshold=3)
    assert s.record("alice", "a.pdf", at(0)) is None
    assert s.record("alice", "b.pdf", at(1)) is None
    burst = s.record("alice", "c.pdf", at(2))
    assert burst is not None
    assert burst.principal == "alice"
    assert burst.keys == ("a.pdf", "b.pdf", "c.pdf")
    assert burst.first_seen == at(0)
    assert burst.last_seen == at(2)


def test_state_survives_a_new_store_and_client(ddb):
    # Each Lambda environment builds its own store; the table is what they share.
    assert store(ddb).record("alice", "a", at(0)) is None
    assert store(ddb).record("alice", "b", at(1)) is None
    other = boto3.client("dynamodb", region_name="us-east-1")
    assert store(other).record("alice", "c", at(2)) is not None


def test_counter_resets_after_firing(ddb):
    s = store(ddb, threshold=2)
    s.record("alice", "a", at(0))
    assert s.record("alice", "b", at(1)) is not None
    assert s.pending("alice") == 0
    assert item(ddb, "alice")["writes"]["M"] == {}
    assert s.record("alice", "c", at(2)) is None


def test_same_key_counts_once(ddb):
    s = store(ddb, threshold=3)
    for second in range(5):
        assert s.record("sync-tool", "settings.json", at(second)) is None
    assert s.pending("sync-tool") == 1


def test_principals_are_counted_apart(ddb):
    s = store(ddb, threshold=2)
    assert s.record("alice", "a", at(0)) is None
    assert s.record("bob", "a", at(1)) is None
    assert s.record("bob", "b", at(2)).principal == "bob"
    assert s.pending("alice") == 1


def test_write_exactly_one_window_old_has_expired(ddb):
    s = store(ddb, threshold=2, window=60)
    s.record("alice", "a", at(0))
    assert s.record("alice", "b", at(60)) is None
    assert s.pending("alice") == 1


def test_late_event_outside_window_is_ignored_without_a_write(ddb):
    s = store(ddb, threshold=2, window=60)
    s.record("alice", "a", at(100))
    version = item(ddb, "alice")["version"]["N"]
    assert s.record("alice", "old", at(30)) is None
    assert item(ddb, "alice")["version"]["N"] == version
    assert s.pending("alice") == 1


def test_late_event_inside_window_counts(ddb):
    s = store(ddb, threshold=2, window=60)
    s.record("alice", "a", at(100))
    burst = s.record("alice", "b", at(80))
    assert burst is not None
    assert burst.keys == ("b", "a")


def test_pending_for_unknown_principal_is_zero(ddb):
    assert store(ddb).pending("nobody") == 0


def test_pending_expires_with_a_later_now(ddb):
    s = store(ddb, window=60)
    s.record("alice", "a", at(0))
    assert s.pending("alice", now=at(30)) == 1
    assert s.pending("alice", now=at(61)) == 0


def test_matches_the_in_memory_detector(ddb):
    rng = random.Random(14)
    writes = []
    second = 0.0
    for _ in range(300):
        second += rng.choice([0.5, 1, 2, 5, 20])
        late = rng.random() < 0.1
        writes.append(
            (
                rng.choice(["alice", "bob", "carol"]),
                f"docs/{rng.randrange(15)}.pdf",
                at(second - (rng.choice([10, 90]) if late else 0)),
            )
        )
    memory = BurstDetector(BurstConfig(threshold=4, window=timedelta(seconds=60)))
    s = store(ddb, threshold=4, window=60)
    expected = memory.record_many(writes)
    got = [b for b in (s.record(*w) for w in writes) if b is not None]
    assert got == expected
    assert len(expected) > 5


# --- what is stored ---


def test_item_layout_and_ttl(ddb):
    s = store(ddb, window=60, ttl_margin=timedelta(minutes=10))
    s.record("alice", "finance/q3 report.pdf", at(5.25))
    stored = item(ddb, "alice")
    assert stored["writes"]["M"] == {
        "finance/q3 report.pdf": {"S": "2026-12-14T10:00:05.250000+00:00"}
    }
    assert stored["clock"]["S"] == "2026-12-14T10:00:05.250000+00:00"
    assert stored["version"]["N"] == "0"
    expected = int((T0 + timedelta(seconds=5.25 + 60 + 600)).timestamp()) + 1
    assert int(stored["expires_at"]["N"]) == expected


def test_ttl_follows_the_clock_not_late_events(ddb):
    s = store(ddb, window=60, ttl_margin=timedelta(0))
    s.record("alice", "a", at(100))
    s.record("alice", "b", at(70))
    assert int(item(ddb, "alice")["expires_at"]["N"]) == int(at(160).timestamp())


def test_version_goes_up_on_every_save(ddb):
    s = store(ddb, threshold=10)
    for n, key in enumerate("abc"):
        s.record("alice", key, at(n))
    assert item(ddb, "alice")["version"]["N"] == "2"


def test_times_in_other_zones_are_stored_in_utc(ddb):
    ist = timezone(timedelta(hours=5, minutes=30))
    s = store(ddb, threshold=2)
    s.record("alice", "a", datetime(2026, 12, 14, 15, 30, tzinfo=ist))
    assert item(ddb, "alice")["clock"]["S"] == "2026-12-14T10:00:00+00:00"
    burst = s.record("alice", "b", at(1))
    assert burst.first_seen == T0


def test_naive_time_is_rejected(ddb):
    with pytest.raises(ValueError, match="no time zone"):
        store(ddb).record("alice", "a", datetime(2026, 12, 14, 10, 0))
    with pytest.raises(ValueError, match="no time zone"):
        store(ddb).pending("nobody", datetime(2026, 12, 14, 10, 0))


def test_expired_item_still_in_the_table_is_harmless(ddb):
    # TTL deletion lags, so an item past expires_at can still be read.
    s = store(ddb, threshold=2, window=60, ttl_margin=timedelta(0))
    s.record("alice", "a", at(0))
    assert s.record("alice", "b", at(3600)) is None
    assert s.pending("alice") == 1


# --- conditional writes ---


def interfere(client, times: int, action):
    """Run ``action`` just before the next ``times`` PutItem calls made by ``client``."""
    left = {"n": times}

    def before_put(**kwargs):
        if left["n"] > 0:
            left["n"] -= 1
            action()

    client.meta.events.register("before-call.dynamodb.PutItem", before_put)


def test_retries_after_a_concurrent_write(ddb):
    rival = store(boto3.client("dynamodb", region_name="us-east-1"), threshold=10)
    s = store(ddb, threshold=10)
    s.record("alice", "a", at(0))
    interfere(ddb, 1, lambda: rival.record("alice", "from-rival", at(1)))
    assert s.record("alice", "b", at(2)) is None
    # Neither write was lost.
    assert s.pending("alice") == 3
    assert item(ddb, "alice")["version"]["N"] == "2"


def test_first_write_races_another_first_write(ddb):
    rival = store(boto3.client("dynamodb", region_name="us-east-1"), threshold=10)
    s = store(ddb, threshold=10)
    interfere(ddb, 1, lambda: rival.record("alice", "from-rival", at(0)))
    s.record("alice", "a", at(1))
    assert s.pending("alice") == 2


def test_burst_goes_to_exactly_one_caller(ddb):
    rival = store(boto3.client("dynamodb", region_name="us-east-1"), threshold=2)
    s = store(ddb, threshold=2)
    s.record("alice", "a", at(0))
    rival_bursts = []
    interfere(ddb, 1, lambda: rival_bursts.append(rival.record("alice", "b", at(1))))
    # The rival completes the burst first; this call then starts a new count.
    assert s.record("alice", "c", at(2)) is None
    assert [b.keys for b in rival_bursts] == [("a", "b")]
    assert s.pending("alice") == 1


def test_gives_up_after_max_attempts(ddb):
    rival = store(boto3.client("dynamodb", region_name="us-east-1"), threshold=100)
    s = store(ddb, threshold=100, max_attempts=3)
    s.record("alice", "a", at(0))
    counter = iter(range(100))
    interfere(ddb, 3, lambda: rival.record("alice", f"r{next(counter)}", at(1)))
    with pytest.raises(BurstStateConflict, match="3 times"):
        s.record("alice", "b", at(2))


def test_backs_off_between_conflicts(ddb, monkeypatch):
    delays = []
    monkeypatch.setattr(burst_store.time, "sleep", delays.append)
    rival = store(boto3.client("dynamodb", region_name="us-east-1"), threshold=100)
    s = store(ddb, threshold=100)
    s.record("alice", "a", at(0))
    counter = iter(range(100))
    # More conflicts than the previous limit of five attempts.
    interfere(ddb, 8, lambda: rival.record("alice", f"r{next(counter)}", at(1)))

    assert s.record("alice", "b", at(2)) is None
    assert s.pending("alice") == 10
    assert len(delays) == 8
    assert all(0 < delay <= burst_store.RETRY_MAX_SECONDS for delay in delays)


def test_no_backoff_after_last_attempt(ddb, monkeypatch):
    delays = []
    monkeypatch.setattr(burst_store.time, "sleep", delays.append)
    rival = store(boto3.client("dynamodb", region_name="us-east-1"), threshold=100)
    s = store(ddb, threshold=100, max_attempts=1)
    interfere(ddb, 1, lambda: rival.record("alice", "r", at(1)))
    with pytest.raises(BurstStateConflict):
        s.record("alice", "b", at(2))
    assert delays == []


def test_other_errors_are_raised(ddb):
    s = DynamoBurstStore("no-such-table", client=ddb)
    with pytest.raises(ClientError):
        s.record("alice", "a", at(0))


def test_bad_settings_are_rejected(ddb):
    with pytest.raises(ValueError, match="max_attempts"):
        DynamoBurstStore(TABLE, client=ddb, max_attempts=0)
    with pytest.raises(ValueError, match="ttl_margin"):
        DynamoBurstStore(TABLE, client=ddb, ttl_margin=timedelta(seconds=-1))


def test_event_receipt_prevents_recount_after_burst(ddb):
    s = store(ddb, threshold=2)
    assert s.record_event("alice", "a", at(0), "a", "first", version_id="v1").receipt.burst is None
    result = s.record_event("alice", "b", at(1), "b", "second", version_id="v2")
    assert result.receipt.burst.versions == (("a", "v1"), ("b", "v2"))
    other = store(ddb, threshold=2)
    replay = other.record_event("alice", "b", at(1), "b", "other")
    assert replay.replayed and replay.receipt == result.receipt
    assert other.record_event("alice", "a", at(0), "a", "new").replayed
    assert s.pending("alice") == 0


def test_lost_transaction_response_replays_committed_result(ddb, monkeypatch):
    from botocore.exceptions import ReadTimeoutError

    s = store(ddb, threshold=1)
    original = ddb.transact_write_items

    def lose_response(**kwargs):
        original(**kwargs)
        raise ReadTimeoutError(endpoint_url="https://example.invalid")

    monkeypatch.setattr(ddb, "transact_write_items", lose_response)
    result = s.record_event("alice", "a", at(0), "event", "first")
    assert result.replayed and result.receipt.burst.keys == ("a",)
    assert s.pending("alice") == 0


def test_concurrent_event_receipt_replays_winner(ddb):
    s = store(ddb, threshold=1)
    rival = store(boto3.client("dynamodb", region_name="us-east-1"), threshold=1)
    winners = []

    def race(**kwargs):
        if not winners:
            winners.append(rival.record_event("alice", "a", at(0), "event", "winner"))

    ddb.meta.events.register("before-call.dynamodb.TransactWriteItems", race)
    result = s.record_event("alice", "a", at(0), "event", "loser")
    assert result.replayed
    assert result.receipt == winners[0].receipt


def test_receipt_ttl_independent_of_expired_window(ddb):
    s = store(ddb, threshold=1)
    before = datetime.now(UTC).timestamp()
    result = s.record_event("alice", "a", at(0), "trigger", "first")
    assert result.receipt.burst is not None
    receipt_key = s._receipt_key("alice", "trigger")
    raw = ddb.get_item(TableName=TABLE, Key={"principal": {"S": receipt_key}})["Item"]
    ttl = int(raw["expires_at"]["N"])
    assert (
        before + timedelta(days=15).total_seconds()
        <= ttl
        <= datetime.now(UTC).timestamp() + timedelta(days=15).total_seconds() + 1
    )
    ddb.delete_item(TableName=TABLE, Key={"principal": {"S": "alice"}})
    replay = s.record_event("alice", "a", at(0), "trigger", "redelivery")
    assert replay.replayed and replay.receipt == result.receipt


@pytest.mark.parametrize(
    "principal,token,event_id",
    [
        ("#event#forged", "token", "event"),
        ("alice", "", "event"),
        ("alice", "token", ""),
    ],
)
def test_receipt_rejects_invalid_namespace_or_identity(ddb, principal, token, event_id):
    with pytest.raises(ValueError):
        store(ddb, threshold=1).record_event(principal, "a", at(0), token, event_id)
