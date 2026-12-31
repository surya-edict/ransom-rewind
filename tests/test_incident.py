import json
from datetime import UTC, datetime, timedelta, timezone

import pytest

from ransom_rewind.burst import Burst
from ransom_rewind.incident import Incident, ObjectRef, incident_from_burst, incident_id

T0 = datetime(2026, 12, 15, 9, 30, 0, tzinfo=UTC)


def burst(*refs: str, principal: str = "arn:aws:iam::111122223333:user/backup") -> Burst:
    return Burst(
        principal=principal,
        keys=refs,
        first_seen=T0,
        last_seen=T0 + timedelta(seconds=len(refs)),
    )


def build(b: Burst) -> Incident:
    return incident_from_burst(b, account="111122223333", region="us-east-1", trigger_event_id="e1")


# --- object references ---


def test_parse_splits_on_the_first_slash():
    ref = ObjectRef.parse("data-bucket/finance/2026/q3 report.pdf")
    assert ref == ObjectRef("data-bucket", "finance/2026/q3 report.pdf")
    assert str(ref) == "data-bucket/finance/2026/q3 report.pdf"


def test_key_may_start_with_a_slash():
    ref = ObjectRef.parse("data-bucket//leading-slash.txt")
    assert ref.key == "/leading-slash.txt"
    assert ObjectRef.parse(str(ref)) == ref


@pytest.mark.parametrize("value", ["no-slash", "/key-without-bucket", "bucket/"])
def test_parse_rejects_bad_references(value):
    with pytest.raises(ValueError):
        ObjectRef.parse(value)


def test_bucket_name_with_slash_is_rejected():
    with pytest.raises(ValueError):
        ObjectRef("a/b", "key")


# --- building an incident ---


def test_incident_carries_principal_objects_and_times():
    incident = build(burst("data/a.pdf", "data/b.docx", "data/c.xlsx"))
    assert incident.principal == "arn:aws:iam::111122223333:user/backup"
    assert incident.keys == ("a.pdf", "b.docx", "c.xlsx")
    assert incident.buckets == ("data",)
    assert incident.started_at == T0
    assert incident.last_write_at == T0 + timedelta(seconds=3)
    assert incident.trigger_event_id == "e1"


def test_objects_keep_the_order_of_the_writes():
    incident = build(burst("data/z.pdf", "data/a.pdf"))
    assert incident.keys == ("z.pdf", "a.pdf")


def test_objects_in_several_buckets():
    incident = build(burst("photos/1.jpg", "data/a.pdf", "photos/2.jpg"))
    assert incident.buckets == ("data", "photos")
    assert incident.objects[1] == ObjectRef("data", "a.pdf")


# --- the incident id ---


def test_same_burst_gives_same_id():
    assert (
        build(burst("data/a", "data/b")).incident_id == build(burst("data/a", "data/b")).incident_id
    )


def test_id_does_not_depend_on_object_order():
    assert (
        build(burst("data/a", "data/b")).incident_id == build(burst("data/b", "data/a")).incident_id
    )


def test_id_changes_with_principal_objects_and_start():
    base = build(burst("data/a", "data/b")).incident_id
    assert build(burst("data/a", "data/c")).incident_id != base
    assert build(burst("data/a", "data/b", principal="other")).incident_id != base
    objects = (ObjectRef("data", "a"), ObjectRef("data", "b"))
    later = incident_id("arn:aws:iam::111122223333:user/backup", T0 + timedelta(seconds=1), objects)
    assert later != base


def test_id_ignores_the_time_zone_of_the_start():
    objects = (ObjectRef("data", "a"),)
    ist = timezone(timedelta(hours=5, minutes=30))
    assert incident_id("p", T0, objects) == incident_id("p", T0.astimezone(ist), objects)


def test_id_is_a_valid_step_functions_execution_name():
    value = build(burst("data/a")).incident_id
    assert value.startswith("inc-")
    assert len(value) <= 80
    assert all(c.isalnum() or c == "-" for c in value)


# --- payload ---


def test_to_dict_is_json_ready():
    incident = build(burst("data/a.pdf", "photos/b.jpg"))
    payload = incident.to_dict()
    assert json.loads(json.dumps(payload)) == payload
    assert payload["incident_id"] == incident.incident_id
    assert payload["object_count"] == 2
    assert payload["buckets"] == ["data", "photos"]
    assert payload["objects"] == [
        {"bucket": "data", "key": "a.pdf"},
        {"bucket": "photos", "key": "b.jpg"},
    ]
    assert payload["started_at"] == "2026-12-15T09:30:00Z"
    assert payload["last_write_at"] == "2026-12-15T09:30:02Z"
    assert payload["account"] == "111122223333"
    assert payload["region"] == "us-east-1"


def test_to_dict_writes_times_in_utc():
    ist = timezone(timedelta(hours=5, minutes=30))
    b = Burst("p", ("data/a",), T0.astimezone(ist), T0.astimezone(ist))
    assert build(b).to_dict()["started_at"] == "2026-12-15T09:30:00Z"


def test_known_versions_are_preserved_in_payload_and_identity():
    b = Burst("alice", ("bucket/a", "bucket/b"), T0, T0, (("bucket/a", "v1"),))
    incident = build(b)
    assert incident.objects[0].version_id == "v1"
    assert incident.to_dict()["objects"] == [
        {"bucket": "bucket", "key": "a", "version_id": "v1"},
        {"bucket": "bucket", "key": "b"},
    ]
    other = build(Burst("alice", b.keys, T0, T0, (("bucket/a", "v2"),)))
    assert other.incident_id != incident.incident_id
