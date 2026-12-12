import copy
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ransom_rewind.events import (
    EventError,
    NotObjectCreated,
    ObjectCreated,
    normalise_reason,
    parse_object_created,
)

DATA = Path(__file__).parent / "data"


def load(name: str) -> dict:
    return json.loads((DATA / name).read_text())


# --- sample events captured on LocalStack ---


def test_put_object_event():
    event = parse_object_created(load("object_created_put.json"))
    assert isinstance(event, ObjectCreated)
    assert event.event_id == "54053e88-6387-455b-b5d2-d930fbf74247"
    assert event.time == datetime(2026, 12, 12, 14, 22, 48, tzinfo=UTC)
    assert event.region == "us-east-1"
    assert event.account == "000000000000"
    assert event.bucket == "rr-capture-1797085362"
    assert event.key == "finance/q3 report.pdf"
    assert event.raw_key == "finance/q3%20report.pdf"
    assert event.version_id == "AaJqopKTMIFR0FUO.59bFpihrLdnJolZ"
    assert event.size == 18
    assert event.etag == "f2b6df39099bb4eb5d30e7e7fa0e8ba6"
    assert event.sequencer == "0062E99A88DC407460"
    assert event.requester == "074255357339"
    assert event.source_ip == "127.0.0.1"
    assert event.reason == "PutObject"
    assert event.s3_uri == "s3://rr-capture-1797085362/finance/q3 report.pdf"


def test_copy_object_event_decodes_plus_and_brackets():
    event = parse_object_created(load("object_created_copy.json"))
    assert event.reason == "CopyObject"
    assert event.raw_key == "archive/q3%2Breport%20%28copy%29.pdf"
    assert event.key == "archive/q3+report (copy).pdf"


def test_unicode_key():
    event = parse_object_created(load("object_created_put_unicode.json"))
    assert event.key == "backups/día-1.bin"
    assert event.size == 6_000_000


def test_multipart_reason_is_normalised():
    event = parse_object_created(load("object_created_multipart.json"))
    assert event.reason == "CompleteMultipartUpload"
    assert event.etag.endswith("-2")
    assert event.size == 9_000_000


def test_delete_event_is_skipped():
    with pytest.raises(NotObjectCreated):
        parse_object_created(load("object_deleted.json"))


def test_key_can_be_left_as_sent():
    event = parse_object_created(load("object_created_put.json"), decode_key=False)
    assert event.key == event.raw_key == "finance/q3%20report.pdf"


def test_result_is_immutable():
    event = parse_object_created(load("object_created_put.json"))
    with pytest.raises(AttributeError):
        event.key = "other"


# --- optional fields ---


def test_unversioned_bucket_has_no_version_id():
    raw = load("object_created_put.json")
    del raw["detail"]["object"]["version-id"]
    assert parse_object_created(raw).version_id is None


def test_missing_optional_fields_are_none():
    raw = load("object_created_put.json")
    for name in ("etag", "sequencer"):
        del raw["detail"]["object"][name]
    del raw["detail"]["source-ip-address"]
    event = parse_object_created(raw)
    assert event.etag is None
    assert event.sequencer is None
    assert event.source_ip is None


def test_time_with_offset_is_kept():
    raw = load("object_created_put.json")
    raw["time"] = "2026-12-12T19:52:48+05:30"
    assert parse_object_created(raw).time == datetime(2026, 12, 12, 14, 22, 48, tzinfo=UTC)


def test_plain_reason_is_unchanged():
    assert normalise_reason("PutObject") == "PutObject"
    assert normalise_reason("s3:ObjectCreated:Put") == "Put"


# --- broken or unexpected events ---


def broken(path: list[str], value=None, delete: bool = False) -> dict:
    raw = copy.deepcopy(load("object_created_put.json"))
    target = raw
    for part in path[:-1]:
        target = target[part]
    if delete:
        del target[path[-1]]
    else:
        target[path[-1]] = value
    return raw


@pytest.mark.parametrize(
    ("path", "value", "delete"),
    [
        (["source"], "aws.ec2", False),
        (["id"], None, True),
        (["time"], "yesterday", False),
        (["time"], "2026-12-12T14:22:48", False),
        (["detail"], None, True),
        (["detail"], "not a dict", False),
        (["detail", "bucket"], None, True),
        (["detail", "bucket", "name"], "", False),
        (["detail", "object"], None, True),
        (["detail", "object", "key"], None, True),
        (["detail", "object", "key"], "bad%C3", False),
        (["detail", "object", "size"], None, True),
        (["detail", "object", "size"], -1, False),
        (["detail", "object", "size"], "18", False),
        (["detail", "object", "size"], True, False),
        (["detail", "object", "version-id"], 5, False),
        (["detail", "requester"], None, True),
        (["detail", "reason"], None, True),
    ],
)
def test_broken_events_raise(path, value, delete):
    with pytest.raises(EventError) as info:
        parse_object_created(broken(path, value, delete))
    assert not isinstance(info.value, NotObjectCreated)


def test_other_detail_type_is_not_object_created():
    raw = load("object_created_put.json")
    raw["detail-type"] = "Object Restore Completed"
    with pytest.raises(NotObjectCreated):
        parse_object_created(raw)


def test_non_mapping_is_rejected():
    with pytest.raises(EventError):
        parse_object_created(["not", "an", "event"])


def test_event_error_is_a_value_error():
    assert issubclass(EventError, ValueError)
