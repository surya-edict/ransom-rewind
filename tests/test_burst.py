from datetime import UTC, datetime, timedelta

import pytest

from ransom_rewind.burst import Burst, BurstConfig, BurstDetector

T0 = datetime(2026, 12, 12, 10, 0, 0, tzinfo=UTC)


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


def detector(threshold: int = 3, window: float = 60) -> BurstDetector:
    return BurstDetector(BurstConfig(threshold=threshold, window=timedelta(seconds=window)))


# --- firing ---


def test_fires_when_count_reaches_threshold():
    d = detector(threshold=3)
    assert d.record("alice", "a.pdf", at(0)) is None
    assert d.record("alice", "b.pdf", at(1)) is None
    burst = d.record("alice", "c.pdf", at(2))
    assert isinstance(burst, Burst)
    assert burst.principal == "alice"
    assert burst.keys == ("a.pdf", "b.pdf", "c.pdf")
    assert burst.count == 3
    assert burst.first_seen == at(0)
    assert burst.last_seen == at(2)
    assert burst.duration == timedelta(seconds=2)


def test_threshold_of_one_fires_on_first_write():
    d = detector(threshold=1)
    burst = d.record("alice", "a.pdf", at(0))
    assert burst is not None
    assert burst.keys == ("a.pdf",)


def test_counter_resets_after_firing():
    d = detector(threshold=2)
    assert d.record("alice", "a", at(0)) is None
    assert d.record("alice", "b", at(1)) is not None
    assert d.pending("alice") == 0
    assert d.record("alice", "c", at(2)) is None
    assert d.record("alice", "d", at(3)) is not None


def test_same_key_counts_once():
    d = detector(threshold=3)
    for second in range(10):
        assert d.record("sync-tool", "settings.json", at(second)) is None
    assert d.pending("sync-tool") == 1


# --- window edges ---


def test_write_just_inside_the_window_counts():
    d = detector(threshold=2, window=60)
    d.record("alice", "a", at(0))
    assert d.record("alice", "b", at(59.999)) is not None


def test_write_exactly_one_window_old_has_expired():
    d = detector(threshold=2, window=60)
    d.record("alice", "a", at(0))
    assert d.record("alice", "b", at(60)) is None
    assert d.pending("alice") == 1


def test_slow_writes_never_fire():
    d = detector(threshold=3, window=60)
    bursts = d.record_many(("alice", f"file-{i}", at(i * 30)) for i in range(20))
    assert bursts == []
    assert d.pending("alice") == 2


def test_rewrite_of_a_key_refreshes_its_time():
    d = detector(threshold=2, window=60)
    d.record("alice", "a", at(0))
    d.record("alice", "a", at(50))
    # "a" was refreshed at 50, so it is still inside the window at 100.
    burst = d.record("alice", "b", at(100))
    assert burst is not None
    assert burst.keys == ("a", "b")
    assert burst.first_seen == at(50)


# --- several principals ---


def test_principals_are_counted_separately():
    d = detector(threshold=3)
    assert d.record("alice", "a", at(0)) is None
    assert d.record("bob", "b", at(0)) is None
    assert d.record("alice", "c", at(1)) is None
    assert d.record("bob", "d", at(1)) is None
    assert d.pending("alice") == 2
    assert d.pending("bob") == 2
    burst = d.record("bob", "e", at(2))
    assert burst is not None
    assert burst.principal == "bob"
    assert burst.keys == ("b", "d", "e")
    assert d.pending("alice") == 2


def test_same_key_from_two_principals_counts_for_each():
    d = detector(threshold=2)
    d.record("alice", "shared.docx", at(0))
    d.record("bob", "shared.docx", at(0))
    assert d.pending("alice") == 1
    assert d.pending("bob") == 1


def test_record_many_returns_each_burst():
    d = detector(threshold=2)
    writes = [
        ("alice", "a", at(0)),
        ("bob", "b", at(0)),
        ("alice", "c", at(1)),
        ("bob", "d", at(2)),
    ]
    bursts = d.record_many(writes)
    assert [b.principal for b in bursts] == ["alice", "bob"]


# --- expiry ---


def test_expire_drops_old_writes_and_forgets_idle_principals():
    d = detector(threshold=5, window=60)
    d.record("alice", "a", at(0))
    d.record("bob", "b", at(30))
    d.expire(at(70))
    assert d.principals == ("bob",)
    assert d.pending("bob") == 1
    d.expire(at(90))
    assert d.principals == ()
    assert d.pending("bob") == 0


def test_pending_with_a_time_expires_first():
    d = detector(threshold=5, window=60)
    d.record("alice", "a", at(0))
    d.record("alice", "b", at(40))
    assert d.pending("alice") == 2
    assert d.pending("alice", now=at(61)) == 1


def test_unknown_principal_has_nothing_pending():
    assert detector().pending("nobody") == 0


# --- out of order events ---


def test_slightly_late_event_still_counts():
    d = detector(threshold=3, window=60)
    d.record("alice", "a", at(10))
    d.record("alice", "b", at(20))
    burst = d.record("alice", "c", at(5))
    assert burst is not None
    assert burst.keys == ("c", "a", "b")
    assert burst.first_seen == at(5)


def test_event_older_than_the_window_is_ignored():
    d = detector(threshold=2, window=60)
    d.record("alice", "a", at(100))
    assert d.record("alice", "b", at(30)) is None
    assert d.pending("alice") == 1


def test_late_event_does_not_move_the_clock_back():
    d = detector(threshold=3, window=60)
    d.record("alice", "a", at(0))
    d.record("alice", "b", at(70))  # "a" expires here
    d.record("alice", "c", at(65))
    assert d.pending("alice") == 2


# --- config ---


@pytest.mark.parametrize(
    "kwargs",
    [
        {"threshold": 0},
        {"window": timedelta(0)},
        {"window": timedelta(seconds=-1)},
    ],
)
def test_bad_config_is_rejected(kwargs):
    with pytest.raises(ValueError, match="must be"):
        BurstConfig(**kwargs)


def test_naive_time_is_rejected():
    # The DynamoDB store refuses naive times, so the in-memory rule does too.
    d = detector()
    with pytest.raises(ValueError, match="no time zone"):
        d.record("alice", "a", datetime(2026, 12, 12, 10, 0))
    with pytest.raises(ValueError, match="no time zone"):
        d.pending("alice", datetime(2026, 12, 12, 10, 0))
    with pytest.raises(ValueError, match="no time zone"):
        d.expire(datetime(2026, 12, 12, 10, 0))
    assert d.principals == ()


def test_defaults():
    cfg = BurstConfig()
    assert cfg.threshold == 10
    assert cfg.window == timedelta(seconds=60)


def test_versions_follow_latest_counted_write():
    d = detector(threshold=2)
    d.record("alice", "a", at(5), version_id="new")
    d.record("alice", "a", at(4), version_id="old")
    result = d.record("alice", "b", at(6), version_id="other")
    assert result.versions == (("a", "new"), ("b", "other"))


def test_memory_receipt_replays_without_counting():
    d = detector(threshold=1)
    original = d.record_event("alice", "a", at(0), "token", "first")
    replay = d.record_event("alice", "a", at(0), "token", "new")
    assert replay.replayed and replay.receipt == original.receipt
    assert d.pending("alice") == 0
