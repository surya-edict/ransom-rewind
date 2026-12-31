#!/usr/bin/env python3
"""Run the LocalStack demo and save its output as text and SVG images."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
from functools import partial
from html import escape
from pathlib import Path

import boto3
import demo

from ransom_rewind.status_server import make_server
from ransom_rewind.verification_store import latest_verification


def save(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")


def capture(command: str, cwd: Path) -> str:
    """Run a command and return a transcript of the command and its output."""
    try:
        result = subprocess.run(
            ["bash", "-o", "pipefail", "-c", command],
            cwd=cwd,
            text=True,
            capture_output=True,
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        raise demo.DemoError(f"{command} failed:\n{exc.stdout}\n{exc.stderr}") from exc
    lines = command.splitlines()
    prompt = "\n".join(("$ " if index == 0 else "> ") + line for index, line in enumerate(lines))
    return prompt + "\n" + result.stdout


def trim_demo(log: str) -> list[str]:
    """Omit details shown separately, marking each omitted section."""
    kept: list[str] = []
    in_policy = False
    for line in log.splitlines():
        if line == "Open the status page with:":
            break
        if re.fullmatch(r"make\[\d+\]: (Entering|Leaving) directory .+", line):
            continue
        if line == "        bucket policy:":
            in_policy = True
            kept.append(line)
            continue
        if in_policy and not (line.lstrip().startswith(("{", "}", "[", "]", '"'))):
            in_policy = False
        if in_policy or (line.startswith("        ") and "  sha256 " in line):
            if not kept or kept[-1] != "[...]":
                kept.append("[...]")
        else:
            kept.append(line)
    return kept


def text_svg(title: str, lines: list[str]) -> str:
    columns = max([len(line) for line in lines] + [len(title)])
    width = max(720, columns * 9 + 48)
    height = 64 + len(lines) * 22 + 12
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img">',
        f"<title>{escape(title)}</title>",
        f'<rect width="{width}" height="{height}" rx="6" fill="#161b22"/>',
        f'<path d="M0 44 H{width}" stroke="#3d444d"/>',
        '<text x="24" y="28" fill="#f0f3f6" font-family="DejaVu Sans, sans-serif" '
        f'font-size="15" font-weight="bold">{escape(title)}</text>',
        '<g font-family="DejaVu Sans Mono, monospace" font-size="15" xml:space="preserve">',
    ]
    for index, line in enumerate(lines):
        if not line:
            continue
        color = "#e6edf3"
        if line.startswith("$ ") or line.startswith("> "):
            color = "#79c0ff"
        elif line.startswith("[done]") or line.startswith("Demo passed."):
            color = "#7ee787"
        y = 70 + index * 22
        spans = "".join(
            f'<tspan x="{24 + match.start() * 9}">{escape(match.group(), quote=False)}</tspan>'
            for match in re.finditer(r"\S+", line)
        )
        out.append(f'<text x="24" y="{y}" fill="{color}">{spans}</text>')
    out.extend(["</g>", "</svg>", ""])
    return "\n".join(out)


def join(parts: list[str]) -> list[str]:
    return "\n".join(part.rstrip("\n") + "\n" for part in parts).rstrip("\n").split("\n")


def clean_png(data: bytes) -> tuple[bytes, int, int]:
    """Keep only the image data chunks of a PNG screenshot."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise demo.DemoError("the browser did not save a PNG screenshot")
    out = bytearray(data[:8])
    pos = 8
    width = height = 0
    while pos + 12 <= len(data):
        size = struct.unpack(">I", data[pos : pos + 4])[0]
        kind = data[pos + 4 : pos + 8]
        chunk = data[pos : pos + 12 + size]
        if kind == b"IHDR":
            width, height = struct.unpack(">II", data[pos + 8 : pos + 16])
        if kind in (b"IHDR", b"PLTE", b"tRNS", b"IDAT", b"IEND"):
            out.extend(chunk)
        pos += 12 + size
        if kind == b"IEND":
            break
    if not width or not height:
        raise demo.DemoError("the browser screenshot has no image header")
    return bytes(out), width, height


def restored_files(work: Path) -> list[str]:
    """Check every current object against the original demo content."""
    s3 = boto3.client("s3", endpoint_url=os.environ["AWS_ENDPOINT_URL"], region_name=demo.REGION)
    files = demo.sample_files(demo.BurstConfig().threshold)
    for key, (original, _) in files.items():
        current = s3.get_object(Bucket=demo.BUCKET, Key=key)["Body"].read()
        if hashlib.sha256(current).digest() != hashlib.sha256(original).digest():
            raise demo.DemoError(f"{key}: current content differs from the original")

    key = "docs/report-00.txt"
    listing = s3.list_object_versions(Bucket=demo.BUCKET, Prefix=key)
    versions = [v for v in listing.get("Versions", []) if v["Key"] == key]
    if not versions:
        raise demo.DemoError(f"{key}: no versions found")
    # S3 lists versions newest first; the last one is the initial demo upload.
    original_id = versions[-1]["VersionId"]
    commands = [
        f"aws s3 ls s3://{demo.BUCKET} --recursive",
        f"aws s3api list-object-versions --bucket {demo.BUCKET} --prefix {key} \\\n"
        "  --query 'Versions[].{Latest:IsLatest,Bytes:Size,VersionId:VersionId}' --output table",
        f"aws s3api get-object --bucket {demo.BUCKET} --key {key} \\\n"
        f"  --version-id {original_id} original.txt > /dev/null",
        f"aws s3 cp s3://{demo.BUCKET}/{key} restored.txt --only-show-errors",
        "head -n 1 restored.txt",
        "sha256sum original.txt restored.txt",
    ]
    parts = [capture(command, work) for command in commands]
    parts = [*parts[:2], "".join(parts[2:])]
    original = (work / "original.txt").read_bytes()
    restored = (work / "restored.txt").read_bytes()
    if original != restored or restored != files[key][0]:
        raise demo.DemoError(f"{key}: the saved original and restored files differ")
    return parts


def status_capture(table: str, output: Path, work: Path, browser: str | None) -> None:
    executable = None
    for candidate in (
        [browser]
        if browser
        else [
            "chrome-headless-shell",
            "chromium",
            "chromium-browser",
            "google-chrome",
            "google-chrome-stable",
        ]
    ):
        if candidate:
            executable = shutil.which(candidate)
            if executable:
                break
    client = boto3.client(
        "dynamodb", endpoint_url=os.environ["AWS_ENDPOINT_URL"], region_name=demo.REGION
    )
    reader = partial(latest_verification, client, table, demo.BUCKET)
    with make_server(reader, demo.BUCKET, port=0) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/"
            payload = json.loads(demo.http_get(url + "api/latest"))
            record = payload.get("record") or {}
            if not record.get("passed"):
                raise demo.DemoError("the status page did not return a passed verification run")
            save(output / "status.json", json.dumps(payload, indent=2) + "\n")
            if executable is None:
                raise demo.DemoError(
                    "no Chromium-based browser found; text captures were saved, "
                    "but the status page screenshot was not taken"
                )
            screenshot = work / "status.png"
            common = [
                executable,
                "--headless",
                "--disable-gpu",
                "--no-first-run",
                "--disable-extensions",
                "--hide-scrollbars",
                f"--user-data-dir={work / 'browser'}",
                "--window-size=800,460",
                "--virtual-time-budget=5000",
            ]
            if hasattr(os, "geteuid") and os.geteuid() == 0:
                common.append("--no-sandbox")
            try:
                dom = subprocess.run(
                    [*common, "--dump-dom", url],
                    text=True,
                    capture_output=True,
                    timeout=40,
                    check=True,
                ).stdout
                if f'<td id="run">{record["run_id"]}</td>' not in dom:
                    raise demo.DemoError("the browser did not display the latest verification run")
                subprocess.run(
                    [*common, f"--screenshot={screenshot}", url],
                    text=True,
                    capture_output=True,
                    timeout=40,
                    check=True,
                )
            except (subprocess.SubprocessError, OSError) as exc:
                raise demo.DemoError(f"could not take the status page screenshot: {exc}") from exc
            if not screenshot.is_file():
                raise demo.DemoError("the browser did not save the status page screenshot")
        finally:
            server.shutdown()
            thread.join()

    png, width, height = clean_png(screenshot.read_bytes())
    (output / "status-page.png").write_bytes(png)
    title = "Ransom-Rewind on LocalStack: restore status page"
    encoded = base64.b64encode(png).decode("ascii")
    total = height + 44
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" '
        f'width="{width}" height="{total}" viewBox="0 0 {width} {total}" role="img">\n'
        f"<title>{escape(title)}</title>\n"
        f'<rect width="{width}" height="{total}" fill="#ffffff"/>\n'
        f'<rect width="{width}" height="44" fill="#161b22"/>\n'
        '<text x="24" y="28" fill="#f0f3f6" font-family="DejaVu Sans, sans-serif" '
        f'font-size="15" font-weight="bold">{escape(title)}</text>\n'
        f'<image x="0" y="44" width="{width}" height="{height}" '
        f'xlink:href="data:image/png;base64,{encoded}"/>\n'
        "</svg>\n"
    )
    save(output / "demo-status.svg", svg)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=demo.positive_port, default=4566)
    parser.add_argument("--output", type=Path, default=demo.ROOT / "demo-capture")
    parser.add_argument("--browser", help="Chromium-based browser used for the status page")
    parser.add_argument(
        "--demo-log",
        type=Path,
        help="use the saved output of a demo whose LocalStack container is still running",
    )
    args = parser.parse_args()

    missing = [tool for tool in ("aws", "jq", "make") if not shutil.which(tool)]
    if missing:
        print(f"error: missing tools: {', '.join(missing)}", file=sys.stderr)
        return 1

    output: Path = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    saved = dict(os.environ)
    try:
        if args.demo_log:
            log = args.demo_log.read_text(encoding="utf-8")
            command = None
        else:
            arguments = [] if args.port == 4566 else ["--port", str(args.port)]
            make = ["make", "demo"]
            if arguments:
                make.append("DEMO_ARGS=" + " ".join(arguments))
            command = "make demo"
            if arguments:
                command += f' DEMO_ARGS="{" ".join(arguments)}"'
            env = dict(os.environ)
            # Run make as an independent command, without recursive directory messages.
            for name in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEFILES"):
                env.pop(name, None)
            env["PATH"] = os.pathsep.join([str(Path(sys.executable).parent), env.get("PATH", "")])
            with (output / "demo.log").open("w", encoding="utf-8") as stream:
                process = subprocess.Popen(
                    make,
                    cwd=demo.ROOT,
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                )
                assert process.stdout is not None
                for line in process.stdout:
                    print(line, end="", flush=True)
                    stream.write(line)
                if process.wait() != 0:
                    raise demo.DemoError("the demo failed; see demo.log")
            log = (output / "demo.log").read_text(encoding="utf-8")

        if "Demo passed." not in log:
            raise demo.DemoError("the demo log does not contain a passed run")
        if f"at http://localhost:{args.port}" not in log or not re.search(
            rf"--bucket {re.escape(demo.BUCKET)} --table (\S+)", log
        ):
            raise demo.DemoError("the demo log does not match the selected LocalStack port")
        table_match = re.search(r"--table (\S+)", log)
        if table_match is None:
            raise demo.DemoError("the demo log does not name the verification table")

        save(output / "demo.log", log)
        demo.configure_environment(args.port)
        os.environ["AWS_PAGER"] = ""

        # Confirm that the selected port belongs to the demo container.
        docker = demo.docker_command()
        info = json.loads(demo.run([*docker, "container", "inspect", demo.CONTAINER]))[0]
        labels = info.get("Config", {}).get("Labels") or {}
        ports = info.get("NetworkSettings", {}).get("Ports") or {}
        bindings = ports.get("4566/tcp") or []
        if labels.get(demo.LABEL) != "true" or not any(
            binding.get("HostPort") == str(args.port) for binding in bindings
        ):
            raise demo.DemoError("the selected port is not the Ransom-Rewind demo container")

        with tempfile.TemporaryDirectory(prefix="ransom-rewind-capture-") as temp:
            work = Path(temp)
            policy = capture(
                f"aws s3api get-bucket-policy --bucket {demo.BUCKET} "
                "--query Policy --output text | jq .",
                work,
            )
            s3 = boto3.client(
                "s3", endpoint_url=os.environ["AWS_ENDPOINT_URL"], region_name=demo.REGION
            )
            if not demo.list_deny_statements(s3, demo.BUCKET):
                raise demo.DemoError("the bucket policy has no containment Deny statement")
            restored = restored_files(work)

            if command is None:
                command = "make demo"
                if args.port != 4566:
                    command += f' DEMO_ARGS="--port {args.port}"'
            save(output / "policy.txt", policy)
            restored_lines = join(restored)
            save(output / "restored.txt", "\n".join(restored_lines) + "\n")

            images = {
                "demo-run": (
                    "Ransom-Rewind on LocalStack: demo run",
                    [f"$ {command}", *trim_demo(log)],
                ),
                "demo-policy": (
                    "Ransom-Rewind on LocalStack: containment bucket policy",
                    policy.splitlines(),
                ),
                "demo-restored": (
                    "Ransom-Rewind on LocalStack: restored files",
                    restored_lines,
                ),
            }
            for name, (title, lines) in images.items():
                save(output / f"{name}.svg", text_svg(title, lines))
            status_capture(table_match.group(1), output, work, args.browser)
    except (demo.DemoError, demo.BotoCoreError, demo.ClientError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        os.environ.clear()
        os.environ.update(saved)

    print(f"LocalStack captures saved to {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
