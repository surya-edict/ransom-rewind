"""Serve the status page and the latest verification run from DynamoDB.

The page in ``status/`` is plain HTML and JavaScript. It asks this server for
``/api/latest``, which returns the newest record written by the nightly
restore check (see ``verification_store``) as JSON. Everything else under
the path is served as a static file from the status directory.

The server uses only the standard library and the default boto3 client, so it
reads LocalStack when ``AWS_ENDPOINT_URL`` points at it and real DynamoDB
otherwise::

    python -m ransom_rewind.status_server --bucket ransom-rewind-watched \\
        --table ransom-rewind-verification-results --port 8080
"""

from __future__ import annotations

import argparse
import json
import logging
from collections.abc import Callable
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import boto3

from ransom_rewind.verification_store import VerificationRecord, latest_verification

logger = logging.getLogger(__name__)

STATUS_DIR = Path(__file__).resolve().parents[2] / "status"
LATEST_PATH = "/api/latest"

LatestReader = Callable[[], VerificationRecord | None]


def latest_payload(read_latest: LatestReader, bucket: str) -> dict[str, Any]:
    """Return the JSON body for ``/api/latest``.

    ``record`` is ``None`` when the bucket has no recorded run yet, so the page
    can say so instead of showing stale or empty numbers.
    """
    record = read_latest()
    return {"bucket": bucket, "record": record.to_dict() if record is not None else None}


class StatusHandler(SimpleHTTPRequestHandler):
    """Static files from the status directory plus one JSON endpoint."""

    def __init__(
        self,
        *args: Any,
        read_latest: LatestReader,
        bucket: str,
        **kwargs: Any,
    ) -> None:
        self._read_latest = read_latest
        self._bucket = bucket
        super().__init__(*args, **kwargs)

    def do_GET(self) -> None:  # noqa: N802 (name set by http.server)
        if urlsplit(self.path).path != LATEST_PATH:
            super().do_GET()
            return
        try:
            body = latest_payload(self._read_latest, self._bucket)
            status = 200
        except Exception:
            logger.exception("could not read the latest verification run")
            body = {"bucket": self._bucket, "error": "could not read verification results"}
            status = 502
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args: Any) -> None:
        logger.info("%s %s", self.address_string(), format % args)


def make_server(
    read_latest: LatestReader,
    bucket: str,
    *,
    host: str = "127.0.0.1",
    port: int = 8080,
    directory: Path = STATUS_DIR,
) -> ThreadingHTTPServer:
    """Build (but do not start) a server for the status page."""
    if not bucket:
        raise ValueError("bucket must be non-empty")
    if not directory.is_dir():
        raise FileNotFoundError(f"status directory not found: {directory}")
    handler = partial(
        StatusHandler, read_latest=read_latest, bucket=bucket, directory=str(directory)
    )
    return ThreadingHTTPServer((host, port), handler)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Serve the restore verification status page.")
    parser.add_argument("--bucket", required=True, help="watched bucket whose runs to show")
    parser.add_argument("--table", required=True, help="verification results table")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(message)s")
    client = boto3.client("dynamodb")
    server = make_server(
        lambda: latest_verification(client, args.table, args.bucket),
        args.bucket,
        host=args.host,
        port=args.port,
    )
    logger.info("serving status page on http://%s:%d/", args.host, server.server_address[1])
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
