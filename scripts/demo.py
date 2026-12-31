#!/usr/bin/env python3
"""Run the full detection, containment, rollback and verification flow on LocalStack.

Every run starts a new LocalStack container of its own and deploys the Terraform
configuration into a temporary working directory. It never talks to real AWS and
does not touch Terraform state or a LocalStack container that it did not create.
The container is left running afterwards so the status page can be opened.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]

import boto3  # noqa: E402
from botocore.config import Config  # noqa: E402
from botocore.exceptions import BotoCoreError, ClientError  # noqa: E402
from simulate import simulate_attack, validate_test_bucket  # noqa: E402

from ransom_rewind.burst import BurstConfig  # noqa: E402
from ransom_rewind.containment import list_deny_statements, statement_id_for_principal  # noqa: E402
from ransom_rewind.status_server import make_server  # noqa: E402
from ransom_rewind.verification_store import latest_verification  # noqa: E402

IMAGE = "localstack/localstack:4.14.0"
CONTAINER = "ransom-rewind-demo"
LABEL = "ransom-rewind.demo"
BUCKET = "ransom-rewind-test"
REGION = "us-east-1"
PREFIX = "docs/"
CONTROL_KEY = "control/untouched.txt"

# Ignore HTTP proxies: every request made here goes to the local emulator.
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class DemoError(Exception):
    """A demo stage did not produce the expected result."""


def configure_environment(port: int) -> str:
    """Point this process and its children at LocalStack with dummy credentials."""
    endpoint = f"http://localhost:{port}"
    for name in list(os.environ):
        if name.startswith(("AWS_", "TF_")) and name != "TF_PLUGIN_CACHE_DIR":
            del os.environ[name]
    for name in ("LOCALSTACK_HOSTNAME", "EDGE_PORT", "LS_PROVIDERS_FILE", "DRY_RUN"):
        os.environ.pop(name, None)
    os.environ.update(
        {
            "AWS_ACCESS_KEY_ID": "test",
            "AWS_SECRET_ACCESS_KEY": "test",
            "AWS_DEFAULT_REGION": REGION,
            "AWS_REGION": REGION,
            "AWS_ENDPOINT_URL": endpoint,
            "AWS_EC2_METADATA_DISABLED": "true",
            "AWS_CONFIG_FILE": os.devnull,
            "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
            "LOCALSTACK_ENDPOINT": endpoint,
            "S3_HOSTNAME": "localhost",
        }
    )
    bypass = ",".join(filter(None, [os.environ.get("NO_PROXY", ""), "localhost", "127.0.0.1"]))
    os.environ["NO_PROXY"] = bypass
    os.environ["no_proxy"] = bypass
    # Find tflocal when the script is run with a virtual environment's Python
    # without activating that environment.
    os.environ["PATH"] = os.pathsep.join(
        [str(Path(sys.executable).parent), os.environ.get("PATH", "")]
    )
    return endpoint


def run(command: Sequence[str], *, cwd: Path | None = None, check: bool = True) -> str:
    result = subprocess.run(list(command), cwd=cwd, text=True, capture_output=True)
    if check and result.returncode != 0:
        lines = (result.stdout + "\n" + result.stderr).strip().splitlines()
        details = "\n".join(line for line in lines if "deprecat" not in line.lower())
        raise DemoError(f"{' '.join(command)} failed with exit code {result.returncode}\n{details}")
    return result.stdout


def docker_command() -> list[str]:
    """Use Docker directly, or through passwordless sudo when the socket requires it."""
    for command in (["docker"], ["sudo", "-n", "docker"]):
        if shutil.which(command[0]) is None:
            continue
        result = subprocess.run(
            [*command, "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        if result.returncode == 0:
            return command
    raise DemoError("Docker is not available; start the Docker daemon and try again")


def remove_demo_containers(docker: list[str]) -> None:
    """Remove the previous demo container and the Lambda containers it started."""
    names = run(
        [
            *docker,
            "container",
            "ls",
            "--all",
            "--filter",
            f"name={CONTAINER}",
            "--format",
            "{{.Names}}",
        ]
    ).splitlines()
    remove: list[str] = []
    if CONTAINER in names:
        info = json.loads(run([*docker, "container", "inspect", CONTAINER]))[0]
        labels = info.get("Config", {}).get("Labels") or {}
        if labels.get(LABEL) != "true":
            raise DemoError(
                f"a container named {CONTAINER} exists but was not created by this demo"
            )
        remove.append(CONTAINER)
    # LocalStack names Lambda containers after its own container.
    remove.extend(name for name in names if name.startswith(f"{CONTAINER}-lambda-"))
    if remove:
        # Stop LocalStack first so that it cannot start more Lambda containers.
        run([*docker, "rm", "--force", "--volumes", *remove])


def port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def http_get(url: str) -> bytes:
    with HTTP.open(url, timeout=5) as response:
        data: bytes = response.read()
        return data


def sample_files(count: int) -> dict[str, tuple[bytes, str]]:
    """Build distinct text, CSV and PDF objects that the detector scores as clean."""
    files: dict[str, tuple[bytes, str]] = {}
    for index in range(count):
        kind = index % 3
        if kind == 0:
            key = f"{PREFIX}report-{index:02d}.txt"
            body = f"Quarterly report {index}. Revenue increased and expenses stayed flat.\n"
            content_type = "text/plain"
        elif kind == 1:
            key = f"{PREFIX}accounts-{index:02d}.csv"
            body = f"id,name,amount\n{index},inventory,125\n{index},delivery,40\n"
            content_type = "text/csv"
        else:
            key = f"{PREFIX}invoice-{index:02d}.pdf"
            body = f"%PDF-1.7\ninvoice {index}\nTotal due: 165\n%%EOF\n"
            content_type = "application/pdf"
        files[key] = ((body * 20).encode(), content_type)
    files[CONTROL_KEY] = (b"This file is outside the simulated attack.\n" * 20, "text/plain")
    return files


@dataclass
class StageTiming:
    name: str
    seconds: float = 0.0
    measured: float | None = None


class Demo:
    def __init__(self, port: int, timeout: float) -> None:
        self.port = port
        self.timeout = timeout
        self.endpoint = f"http://localhost:{port}"
        self.docker: list[str] = ["docker"]
        self.timings: list[StageTiming] = []
        self.s3: Any = None
        self.states: Any = None
        self.outputs: dict[str, Any] = {}
        self.finished: dict[str, dict[str, Any]] = {}

    def say(self, message: str) -> None:
        print(message, flush=True)

    @contextmanager
    def stage(self, name: str) -> Iterator[StageTiming]:
        self.say(f"[start] {name}")
        started = time.monotonic()
        timing = StageTiming(name)
        try:
            yield timing
        except BaseException:
            self.say(f"[fail]  {name} ({time.monotonic() - started:.2f} s)")
            raise
        seconds = timing.measured if timing.measured is not None else time.monotonic() - started
        timing.seconds = seconds
        self.timings.append(timing)
        self.say(f"[done]  {name} ({seconds:.2f} s)")

    def wait(self, description: str, check: Callable[[], Any]) -> Any:
        deadline = time.monotonic() + self.timeout
        while True:
            result = check()
            if result is not None:
                return result
            if time.monotonic() >= deadline:
                raise DemoError(f"timed out after {self.timeout:g} s waiting for {description}")
            time.sleep(0.5)

    def preflight(self) -> None:
        missing = [tool for tool in ("docker", "terraform", "tflocal") if not shutil.which(tool)]
        if missing:
            raise DemoError(f"missing tools: {', '.join(missing)}; see docs/local-setup.md")
        self.docker = docker_command()

    def start_localstack(self) -> None:
        names = run(
            [
                *self.docker,
                "container",
                "ls",
                "--all",
                "--filter",
                f"name={CONTAINER}",
                "--format",
                "{{.Names}}",
            ]
        ).splitlines()
        previous = False
        if CONTAINER in names:
            info = json.loads(run([*self.docker, "container", "inspect", CONTAINER]))[0]
            labels = info.get("Config", {}).get("Labels") or {}
            if labels.get(LABEL) != "true":
                raise DemoError(
                    f"a container named {CONTAINER} exists but was not created by this demo"
                )
            previous = True

        if port_in_use(self.port):
            own_port = False
            if previous:
                ports = info.get("NetworkSettings", {}).get("Ports") or {}
                own_port = any(
                    binding.get("HostPort") == str(self.port)
                    for binding in (ports.get("4566/tcp") or [])
                )
            if not own_port:
                raise DemoError(
                    f"port {self.port} is already in use; stop the service using it or "
                    "run the demo with another port, for example --port 4567"
                )

        remove_demo_containers(self.docker)
        run(
            [
                *self.docker,
                "run",
                "--detach",
                "--name",
                CONTAINER,
                "--label",
                f"{LABEL}=true",
                "--publish",
                f"127.0.0.1:{self.port}:4566",
                "--mount",
                "type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock",
                IMAGE,
            ]
        )

        def healthy() -> bool | None:
            try:
                http_get(f"{self.endpoint}/_localstack/health")
            except (urllib.error.URLError, OSError):
                return None
            return True

        self.wait("LocalStack to start", healthy)
        config = Config(read_timeout=120, retries={"max_attempts": 3, "mode": "standard"})
        self.s3 = boto3.client("s3", endpoint_url=self.endpoint, region_name=REGION, config=config)
        self.states = boto3.client(
            "stepfunctions", endpoint_url=self.endpoint, region_name=REGION, config=config
        )
        if self.s3.list_buckets()["Buckets"]:
            raise DemoError("the new LocalStack container is not empty")
        self.say(f"        {IMAGE} at {self.endpoint}")

    def deploy(self, workspace: Path) -> None:
        infra = workspace / "infra"
        infra.mkdir()
        for source in (ROOT / "infra").iterdir():
            if source.is_file() and (
                (source.suffix == ".tf" and not source.name.endswith("_override.tf"))
                or source.name == "state_machine.asl.json"
            ):
                shutil.copy2(source, infra / source.name)
        shutil.copytree(
            ROOT / "src",
            workspace / "src",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info"),
        )
        if "TF_PLUGIN_CACHE_DIR" not in os.environ:
            # Reuse downloaded providers between runs without saving them in the repository.
            cache = ROOT / "infra" / ".build" / "demo-providers"
            cache.mkdir(parents=True, exist_ok=True)
            os.environ["TF_PLUGIN_CACHE_DIR"] = str(cache)

        validate_test_bucket(BUCKET)
        run(["tflocal", "init", "-input=false", "-no-color"], cwd=infra)
        run(
            [
                "tflocal",
                "apply",
                "-auto-approve",
                "-input=false",
                "-no-color",
                "-var",
                f"name_prefix={CONTAINER}",
                "-var",
                f"bucket_name={BUCKET}",
                "-var",
                "localstack_demo=true",
            ],
            cwd=infra,
        )
        # The demo always uses the local backend in its temporary workspace.
        state = json.loads((infra / "terraform.tfstate").read_text())
        self.outputs = {name: item["value"] for name, item in state["outputs"].items()}

        events = boto3.client("events", endpoint_url=self.endpoint, region_name=REGION)
        targets = events.list_targets_by_rule(Rule=self.outputs["object_created_rule_name"])
        arns = [target["Arn"] for target in targets["Targets"]]
        if arns != [self.outputs["state_machine_arn"]]:
            raise DemoError(f"expected EventBridge to target only the state machine, got {arns}")
        self.say(
            f"        deployed {self.outputs['watched_bucket_name']}; "
            "EventBridge starts the state machine directly"
        )

    def executions(self) -> dict[str, list[dict[str, Any]]]:
        """Return executions grouped by the object version that started them."""
        found: dict[str, list[dict[str, Any]]] = {}
        paginator = self.states.get_paginator("list_executions")
        for page in paginator.paginate(stateMachineArn=self.outputs["state_machine_arn"]):
            for summary in page["executions"]:
                arn = summary["executionArn"]
                execution = self.finished.get(arn)
                if execution is None:
                    execution = self.states.describe_execution(executionArn=arn)
                    if execution["status"] != "RUNNING":
                        self.finished[arn] = execution
                data = json.loads(execution["input"])
                version = data["detail"]["object"].get("version-id", "")
                found.setdefault(version, []).append(execution)
        return found

    def history(self, execution_arn: str) -> dict[str, dict[str, Any]]:
        """Return the entry and exit events of each state in an execution."""
        result: dict[str, dict[str, Any]] = {}
        paginator = self.states.get_paginator("get_execution_history")
        for page in paginator.paginate(executionArn=execution_arn):
            for event in page["events"]:
                entered = event.get("stateEnteredEventDetails")
                exited = event.get("stateExitedEventDetails")
                if entered:
                    state = result.setdefault(entered["name"], {})
                    state.setdefault("start", event["timestamp"])
                if exited:
                    state = result.setdefault(exited["name"], {})
                    state["end"] = event["timestamp"]
                    if exited.get("output"):
                        state["output"] = json.loads(exited["output"])
        return result

    def upload(self, files: dict[str, tuple[bytes, str]]) -> dict[str, str]:
        versions: dict[str, str] = {}
        for key, (body, content_type) in files.items():
            response = self.s3.put_object(
                Bucket=BUCKET,
                Key=key,
                Body=body,
                ContentType=content_type,
                Metadata={"purpose": "local-demo"},
            )
            versions[key] = response["VersionId"]
        self.say(f"        uploaded {len(files)} files to {BUCKET}")
        return versions

    def completed(self, versions: dict[str, str]) -> dict[str, dict[str, Any]] | None:
        executions = self.executions()
        result: dict[str, dict[str, Any]] = {}
        for key, version in versions.items():
            runs = executions.get(version, [])
            if len(runs) > 1:
                raise DemoError(f"{key}: {len(runs)} executions for one object version")
            if not runs:
                continue
            execution = runs[0]
            status = execution["status"]
            if status == "RUNNING":
                continue
            if status != "SUCCEEDED":
                raise DemoError(
                    f"{key}: execution {status}: "
                    f"{execution.get('error', '')} {execution.get('cause', '')}"
                )
            output = json.loads(execution.get("output") or "{}")
            if "error" in output:
                raise DemoError(f"{key}: {output['error']}")
            result[key] = {**execution, "data": output}
        return result if len(result) == len(versions) else None

    def read(self, key: str, version_id: str | None = None) -> dict[str, Any]:
        params = {"Bucket": BUCKET, "Key": key}
        if version_id is not None:
            params["VersionId"] = version_id
        response = self.s3.get_object(**params)
        with response["Body"] as stream:
            data = stream.read()
        return {**response, "data": data}

    def versions_after_attack(self, files: dict[str, tuple[bytes, str]]) -> dict[str, str]:
        versions: dict[str, str] = {}
        for key in files:
            if key == CONTROL_KEY:
                continue
            listing = self.s3.list_object_versions(Bucket=BUCKET, Prefix=key)
            history = [v for v in listing.get("Versions", []) if v["Key"] == key]
            # S3 lists the newest version first. Rollback may already have added a third.
            if len(history) not in (2, 3):
                raise DemoError(f"{key}: unexpected number of versions after the simulation")
            attack_version = history[-2]["VersionId"]
            current = self.read(key, attack_version)
            if current["data"] == files[key][0]:
                raise DemoError(f"{key}: the simulator did not overwrite the file")
            versions[key] = attack_version
        return versions

    def wait_state(self, execution_arn: str, name: str) -> dict[str, Any]:
        def check() -> dict[str, Any] | None:
            history = self.history(execution_arn)
            state = history.get(name, {})
            if "end" in state and "error" not in state.get("output", {}):
                return state
            execution = self.states.describe_execution(executionArn=execution_arn)
            if execution["status"] != "RUNNING":
                raise DemoError(
                    f"execution ended with {execution['status']} before completing {name}: "
                    f"{execution.get('error', '')} {execution.get('cause', '')}"
                )
            return None

        result: dict[str, Any] = self.wait(name, check)
        return result

    def find_incident(self, attacked: dict[str, str]) -> dict[str, Any]:
        def check() -> dict[str, Any] | None:
            executions = self.executions()
            incidents: dict[str, dict[str, Any]] = {}
            detected = 0
            for key, version in attacked.items():
                runs = executions.get(version, [])
                if not runs:
                    continue
                if len(runs) > 1:
                    raise DemoError(f"{key}: {len(runs)} executions for one object version")
                execution = runs[0]
                if execution["status"] not in ("RUNNING", "SUCCEEDED"):
                    raise DemoError(
                        f"{key}: detection execution {execution['status']}: "
                        f"{execution.get('error', '')} {execution.get('cause', '')}"
                    )
                history = self.history(execution["executionArn"])
                state = history.get("DetectObject", {})
                output = state.get("output", {})
                if "error" in output:
                    raise DemoError(f"{key}: detection failed: {output['error']}")
                if "end" not in state:
                    continue
                detected += 1
                detection = output.get("detection", {})
                if not detection.get("suspicious"):
                    raise DemoError(f"{key}: overwritten file was not detected as suspicious")
                if detection.get("incident"):
                    incidents[execution["executionArn"]] = {
                        "arn": execution["executionArn"],
                        "execution": execution,
                        "incident": detection["incident"],
                        "end": state["end"],
                    }
            if detected < len(attacked):
                return None
            if len(incidents) != 1:
                raise DemoError(f"expected one incident, found {len(incidents)}")
            return next(iter(incidents.values()))

        result: dict[str, Any] = self.wait("detection of the overwritten files", check)
        return result

    def verify(self) -> None:
        config = Config(read_timeout=120, retries={"max_attempts": 0})
        client = boto3.client(
            "lambda", endpoint_url=self.endpoint, region_name=REGION, config=config
        )
        response = client.invoke(
            FunctionName=self.outputs["verification_function_name"],
            InvocationType="RequestResponse",
            Payload=b"{}",
        )
        with response["Payload"] as stream:
            record = json.loads(stream.read() or b"null")
        if response.get("FunctionError"):
            raise DemoError(f"verification Lambda failed: {record}")
        if not isinstance(record, dict) or not record.get("passed"):
            raise DemoError(f"restore verification did not pass: {record}")

        dynamodb = boto3.client("dynamodb", endpoint_url=self.endpoint, region_name=REGION)
        reader = partial(
            latest_verification,
            dynamodb,
            self.outputs["verification_results_table_name"],
            BUCKET,
        )
        with make_server(reader, BUCKET, port=0) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{server.server_address[1]}"
                http_get(base + "/")
                payload = json.loads(http_get(base + "/api/latest"))
            finally:
                server.shutdown()
                thread.join()
        served = payload.get("record") or {}
        if served.get("run_id") != record.get("run_id") or not served.get("passed"):
            raise DemoError("the status page did not return the verification run")
        self.say(
            f"        verified {record['verified_count']} of {record['sample_size']} sampled "
            f"objects; sample verification {record['sample_duration_seconds']:.3f} s, "
            f"newest verified sample age {record['newest_verified_sample_age_seconds']:.3f} s"
        )
        self.say("        status page returned the same verification record")

    def execute(self) -> None:
        started = time.monotonic()
        self.preflight()
        self.say("Ransom-Rewind demo on LocalStack. Timings are from the local emulator.")
        files = sample_files(BurstConfig().threshold)
        target_count = len(files) - 1

        with self.stage("Start clean LocalStack"):
            self.start_localstack()

        with (
            self.stage("Apply Terraform"),
            tempfile.TemporaryDirectory(prefix="ransom-rewind-demo-") as temp,
        ):
            self.deploy(Path(temp))

        with self.stage("Upload sample files"):
            original_versions = self.upload(files)
            baseline = self.wait(
                "detection of sample files", lambda: self.completed(original_versions)
            )
            for key, execution in baseline.items():
                detection = execution["data"].get("detection", {})
                if detection.get("status") != "scored" or detection.get("suspicious"):
                    raise DemoError(f"{key}: sample file was not scored as clean: {detection}")
                if detection.get("incident"):
                    raise DemoError(f"{key}: sample file raised an unexpected incident")
            self.say(f"        {len(baseline)} files scored as clean, with no incident")

        with self.stage("Simulate ransomware writes"):
            overwritten = simulate_attack(
                BUCKET, key_prefix=PREFIX, limit=target_count, s3_client=self.s3
            )
            if len(overwritten) != target_count:
                raise DemoError(
                    f"expected to overwrite {target_count} files, got {len(overwritten)}"
                )
            attacked = self.versions_after_attack(files)
            self.say(f"        overwrote {len(overwritten)} files with random bytes")

        with self.stage("Detect incident") as timing:
            found = self.find_incident(attacked)
            incident = found["incident"]
            if sorted(item["key"] for item in incident["objects"]) != sorted(attacked):
                raise DemoError("the incident does not list exactly the overwritten files")
            executions = self.executions()
            first = min(executions[version][0]["startDate"] for version in attacked.values())
            timing.measured = max(0.0, (found["end"] - first).total_seconds())
            self.say(
                f"        {len(attacked)} suspicious files; incident for principal "
                f"{incident['principal']}"
            )

        with self.stage("Contain writer") as timing:
            contained = self.wait_state(found["arn"], "ContainWriter")
            statements = list_deny_statements(self.s3, BUCKET)
            # This is demonstration evidence, not attribution of a real writer.
            demo_principal = "arn:aws:iam::000000000000:role/ransom-rewind-demo-writer"
            applied = contained["output"]["containment"]
            if (
                applied["principal"] != demo_principal
                or applied["requester"] != incident["principal"]
            ):
                raise DemoError("expected the isolated synthetic writer policy")
            expected_sid = statement_id_for_principal(demo_principal)
            matches = [
                statement
                for statement in statements
                if statement.get("Sid") == expected_sid
                and statement.get("Effect") == "Deny"
                and statement.get("Principal") == {"AWS": demo_principal}
            ]
            if len(matches) != 1:
                raise DemoError("the bucket policy does not contain the expected Deny statement")
            timing.measured = (contained["end"] - contained["start"]).total_seconds()
            self.say("        bucket policy:")
            for line in json.dumps(matches[0], indent=2).splitlines():
                self.say(f"        {line}")
            self.say("        Synthetic writer role; LocalStack records but does not enforce Deny")

        with self.stage("Roll back objects") as timing:
            rolled = self.wait_state(found["arn"], "RollbackObjects")
            report = rolled["output"]["rollback"]
            if not report.get("all_succeeded") or report.get("restored_count") != target_count:
                raise DemoError(
                    f"rollback did not restore every file: restored "
                    f"{report.get('restored_count')}, failed {report.get('failed_count')}"
                )
            timing.measured = (rolled["end"] - rolled["start"]).total_seconds()
            self.say(f"        restored {report['restored_count']} files")

        with self.stage("Check restored files"):
            self.wait("the restored files to be detected", lambda: self.restored_events(attacked))
            self.wait("the attack executions", lambda: self.completed(attacked))
            for key, (original, content_type) in files.items():
                current = self.read(key)
                digest = hashlib.sha256(current["data"]).hexdigest()
                if digest != hashlib.sha256(original).hexdigest():
                    raise DemoError(f"{key}: restored content differs from the original")
                if current.get("ContentType") != content_type:
                    raise DemoError(f"{key}: content type changed to {current.get('ContentType')}")
                if key == CONTROL_KEY:
                    if current.get("VersionId") != original_versions[key]:
                        raise DemoError(f"{key}: control file was changed")
                elif current.get("VersionId") in (original_versions[key], attacked[key]):
                    raise DemoError(f"{key}: expected the restored content in a new version")
                self.say(f"        {key}  sha256 {digest[:16]}  matches original")

        with self.stage("Verify restore and check status page"):
            self.verify()

        self.say("")
        self.say("Stage timings (LocalStack)")
        width = max(len(item.name) for item in self.timings)
        for item in self.timings:
            self.say(f"  {item.name:<{width}}  {item.seconds:7.2f} s")
        self.say(f"  {'Total':<{width}}  {time.monotonic() - started:7.2f} s")
        self.say("")
        self.say(f"Demo passed. LocalStack is still running in the {CONTAINER} container.")
        self.say("Open the status page with:")
        self.say(
            f"  AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION={REGION} \\"
        )
        self.say(
            f"  AWS_ENDPOINT_URL={self.endpoint} PYTHONPATH=src python -m "
            f"ransom_rewind.status_server \\"
        )
        self.say(
            f"    --bucket {BUCKET} "
            f"--table {self.outputs['verification_results_table_name']} --port 8080"
        )
        self.say(
            "Then visit http://127.0.0.1:8080/. Remove the demo containers with make demo-clean."
        )

    def restored_events(self, attacked: dict[str, str]) -> bool | None:
        restored: dict[str, str] = {}
        for key in attacked:
            current = self.s3.head_object(Bucket=BUCKET, Key=key)
            restored[key] = current["VersionId"]
        completed = self.completed(restored)
        if completed is None:
            return None
        for key, execution in completed.items():
            detection = execution["data"].get("detection", {})
            if detection.get("status") != "scored" or detection.get("suspicious"):
                raise DemoError(f"{key}: restored file was not scored as clean: {detection}")
        return True


def positive_port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("port must be a number") from exc
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the full Ransom-Rewind demo on a clean LocalStack container."
    )
    parser.add_argument(
        "--port",
        type=positive_port,
        default=4566,
        help="local port for the demo's LocalStack container (default: 4566)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=180,
        help="seconds to wait for each asynchronous step (default: 180)",
    )
    parser.add_argument(
        "--cleanup",
        action="store_true",
        help="remove the demo's LocalStack container and its Lambda containers",
    )
    args = parser.parse_args(argv)
    if args.cleanup:
        try:
            remove_demo_containers(docker_command())
        except (DemoError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print("Demo containers removed.")
        return 0
    if not 0 < args.timeout < float("inf"):
        parser.error("--timeout must be a finite number above zero")

    saved = dict(os.environ)
    configure_environment(args.port)
    try:
        Demo(args.port, args.timeout).execute()
    except KeyboardInterrupt:
        print("demo interrupted", file=sys.stderr)
        return 130
    except (DemoError, BotoCoreError, ClientError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        os.environ.clear()
        os.environ.update(saved)
    return 0


if __name__ == "__main__":
    sys.exit(main())
