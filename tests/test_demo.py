"""Tests for the local demo runner. None of them needs Docker or LocalStack."""

from __future__ import annotations

import importlib.util
import json
import os
import random
import sys
from pathlib import Path
from typing import Any

import boto3
import pytest
from moto import mock_aws

from ransom_rewind.detector import score_object

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "demo.py"
_spec = importlib.util.spec_from_file_location("demo", SCRIPT)
assert _spec is not None and _spec.loader is not None
demo = importlib.util.module_from_spec(_spec)
sys.modules["demo"] = demo
_spec.loader.exec_module(demo)


def test_environment_always_points_at_localstack(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "environ", dict(os.environ))
    os.environ.update(
        {
            "AWS_ACCESS_KEY_ID": "other",
            "AWS_SECRET_ACCESS_KEY": "other",
            "AWS_SESSION_TOKEN": "other",
            "AWS_PROFILE": "other",
            "AWS_ENDPOINT_URL": "https://example.com",
            "AWS_ENDPOINT_URL_S3": "https://example.com",
            "TF_VAR_bucket_name": "production",
            "TF_PLUGIN_CACHE_DIR": "/tmp/providers",
        }
    )

    assert demo.configure_environment(4567) == "http://localhost:4567"
    assert os.environ["AWS_ENDPOINT_URL"] == "http://localhost:4567"
    assert os.environ["AWS_ACCESS_KEY_ID"] == "test"
    assert os.environ["AWS_SECRET_ACCESS_KEY"] == "test"
    assert os.environ["S3_HOSTNAME"] == "localhost"
    assert os.environ["TF_PLUGIN_CACHE_DIR"] == "/tmp/providers"
    for name in ("AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_ENDPOINT_URL_S3", "TF_VAR_bucket_name"):
        assert name not in os.environ


def test_sample_files_are_clean_and_overwrites_are_suspicious() -> None:
    files = demo.sample_files(10)
    assert len(files) == 11
    assert len({body for body, _ in files.values()}) == 11
    rng = random.Random(1)
    for key, (body, _) in files.items():
        assert not score_object(key, body).suspicious, key
        assert score_object(key, rng.randbytes(4096)).suspicious, key


class FakeDocker:
    def __init__(self, containers: dict[str, dict[str, str]]) -> None:
        self.containers = containers
        self.removed: list[str] = []

    def __call__(self, command: list[str], **kwargs: Any) -> str:
        args = command[1:]
        if args[:2] == ["container", "ls"]:
            return "\n".join(name for name in self.containers if demo.CONTAINER in name)
        if args[:2] == ["container", "inspect"]:
            name = args[2]
            return json.dumps(
                [
                    {
                        "Config": {"Labels": self.containers[name]},
                        "NetworkSettings": {"Ports": {}},
                    }
                ]
            )
        if args[0] == "rm":
            self.removed.extend(args[3:])
            return ""
        raise AssertionError(f"unexpected Docker command: {command}")


def test_cleanup_removes_only_demo_containers(monkeypatch: pytest.MonkeyPatch) -> None:
    docker = FakeDocker(
        {
            "localstack": {},
            demo.CONTAINER: {demo.LABEL: "true"},
            f"{demo.CONTAINER}-lambda-detect-1": {},
            f"{demo.CONTAINER}-other": {},
        }
    )
    monkeypatch.setattr(demo, "run", docker)
    demo.remove_demo_containers(["docker"])
    assert docker.removed == [demo.CONTAINER, f"{demo.CONTAINER}-lambda-detect-1"]


def test_cleanup_refuses_a_container_it_did_not_create(monkeypatch: pytest.MonkeyPatch) -> None:
    docker = FakeDocker({demo.CONTAINER: {}, f"{demo.CONTAINER}-lambda-detect-1": {}})
    monkeypatch.setattr(demo, "run", docker)
    with pytest.raises(demo.DemoError, match="was not created by this demo"):
        demo.remove_demo_containers(["docker"])
    assert docker.removed == []


def test_occupied_port_leaves_existing_containers_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    docker = FakeDocker({demo.CONTAINER: {demo.LABEL: "true"}})
    monkeypatch.setattr(demo, "run", docker)
    monkeypatch.setattr(demo, "port_in_use", lambda port: True)
    with pytest.raises(demo.DemoError, match="port 4566 is already in use"):
        demo.Demo(4566, 1).start_localstack()
    assert docker.removed == []


class FakeStates:
    def __init__(self, executions: list[dict[str, Any]]) -> None:
        self.executions = executions

    def get_paginator(self, name: str) -> FakeStates:
        assert name == "list_executions"
        return self

    def paginate(self, **kwargs: Any) -> list[dict[str, Any]]:
        return [{"executions": [{"executionArn": e["executionArn"]} for e in self.executions]}]

    def describe_execution(self, executionArn: str) -> dict[str, Any]:  # noqa: N803
        return next(e for e in self.executions if e["executionArn"] == executionArn)


def execution(arn: str, status: str, output: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "executionArn": arn,
        "status": status,
        "input": json.dumps({"detail": {"object": {"version-id": "v1"}}}),
        "output": json.dumps(output or {"detection": {"status": "scored"}}),
        "error": "DetectionFailed" if status == "FAILED" else "",
    }


def runner(*executions: dict[str, Any]) -> Any:
    result = demo.Demo(4566, 1)
    result.states = FakeStates(list(executions))
    result.outputs = {"state_machine_arn": "state-machine"}
    return result


def test_completed_waits_for_each_version() -> None:
    assert runner().completed({"a.txt": "v1"}) is None
    assert runner(execution("e1", "RUNNING")).completed({"a.txt": "v1"}) is None
    done = runner(execution("e1", "SUCCEEDED")).completed({"a.txt": "v1"})
    assert done["a.txt"]["data"]["detection"]["status"] == "scored"


def test_completed_rejects_failed_and_duplicate_executions() -> None:
    with pytest.raises(demo.DemoError, match="DetectionFailed"):
        runner(execution("e1", "FAILED")).completed({"a.txt": "v1"})
    with pytest.raises(demo.DemoError, match="2 executions"):
        runner(execution("e1", "SUCCEEDED"), execution("e2", "SUCCEEDED")).completed(
            {"a.txt": "v1"}
        )


@mock_aws
def test_finds_attack_version_even_if_rollback_already_finished(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("AWS_ENDPOINT_URL", raising=False)
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(name, "test")
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket=demo.BUCKET)
    s3.put_bucket_versioning(Bucket=demo.BUCKET, VersioningConfiguration={"Status": "Enabled"})
    files = demo.sample_files(3)
    result = demo.Demo(4566, 1)
    result.s3 = s3
    result.upload(files)
    demo.simulate_attack(demo.BUCKET, key_prefix=demo.PREFIX, s3_client=s3)

    attacked = result.versions_after_attack(files)
    key = next(iter(attacked))
    s3.put_object(Bucket=demo.BUCKET, Key=key, Body=files[key][0])
    assert result.versions_after_attack(files) == attacked
    assert demo.CONTROL_KEY not in attacked


def test_stage_prints_failure_and_propagates_it(capsys: pytest.CaptureFixture[str]) -> None:
    result = demo.Demo(4566, 1)
    with result.stage("first"):
        pass
    with pytest.raises(demo.DemoError), result.stage("second"):
        raise demo.DemoError("broken")
    output = capsys.readouterr().out
    assert "[done]  first" in output
    assert "[fail]  second" in output
    assert [timing.name for timing in result.timings] == ["first"]


def test_wait_times_out() -> None:
    with pytest.raises(demo.DemoError, match="timed out"):
        demo.Demo(4566, 0.01).wait("an execution", lambda: None)
