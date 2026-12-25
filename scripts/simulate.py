#!/usr/bin/env python3
"""Overwrite objects in a test bucket with random bytes to imitate ransomware.

The simulator is meant for demos and tests only. It refuses to touch any bucket
whose name does not start with ``TEST_BUCKET_PREFIX``, and it checks this before
making any S3 call. Each chosen object is replaced by random bytes under the
same key, so on a versioned bucket the clean copy stays in the version history
and the detector sees both high entropy and a mismatch between the content and
the file extension.

Example, against LocalStack::

    python scripts/simulate.py --bucket ransom-rewind-test --dry-run
    python scripts/simulate.py --bucket ransom-rewind-test --prefix docs/ --limit 20
"""

from __future__ import annotations

import argparse
import os
import secrets
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

# Only buckets whose names start with this prefix may be overwritten. The local
# setup guide uses the bucket "ransom-rewind-test", which matches.
TEST_BUCKET_PREFIX = "ransom-rewind-test"

# Small objects are padded to this size so the entropy of the random bytes is
# reliably high.
MIN_OVERWRITE_SIZE = 4096


@dataclass(frozen=True)
class OverwrittenObject:
    """One object the simulator overwrote, or would overwrite in a dry run."""

    key: str
    original_size: int
    new_size: int


def validate_test_bucket(bucket: str) -> None:
    """Raise ``ValueError`` unless ``bucket`` starts with the test prefix."""
    if not bucket.startswith(TEST_BUCKET_PREFIX):
        raise ValueError(
            f"refusing to run on bucket {bucket!r}: the name must start with {TEST_BUCKET_PREFIX!r}"
        )


def _list_keys(s3: Any, bucket: str, key_prefix: str, limit: int | None) -> list[tuple[str, int]]:
    found: list[tuple[str, int]] = []
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket, Prefix=key_prefix):
        for item in page.get("Contents", []):
            found.append((item["Key"], item["Size"]))
            if limit is not None and len(found) >= limit:
                return found
    return found


def simulate_attack(
    bucket: str,
    *,
    key_prefix: str = "",
    limit: int | None = None,
    size: int | None = None,
    dry_run: bool = False,
    endpoint_url: str | None = None,
    region: str | None = None,
    s3_client: Any = None,
) -> list[OverwrittenObject]:
    """Overwrite objects in a test bucket with random bytes.

    Only keys under ``key_prefix`` are considered, and at most ``limit`` of
    them. By default each object keeps its size, raised to
    ``MIN_OVERWRITE_SIZE`` when it is smaller; ``size`` sets a fixed size
    instead. With ``dry_run`` the objects are listed but nothing is written.
    Returns one entry per object, in listing order.
    """
    validate_test_bucket(bucket)
    if limit is not None and limit < 1:
        raise ValueError("limit must be at least 1")
    if size is not None and size < 1:
        raise ValueError("size must be at least 1")

    s3 = s3_client or boto3.client("s3", endpoint_url=endpoint_url, region_name=region)
    results: list[OverwrittenObject] = []
    for key, original_size in _list_keys(s3, bucket, key_prefix, limit):
        new_size = size if size is not None else max(original_size, MIN_OVERWRITE_SIZE)
        if not dry_run:
            s3.put_object(Bucket=bucket, Key=key, Body=secrets.token_bytes(new_size))
        results.append(OverwrittenObject(key, original_size, new_size))
    return results


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Overwrite objects in a test bucket with random bytes to imitate ransomware. "
            f"The bucket name must start with {TEST_BUCKET_PREFIX!r}."
        )
    )
    parser.add_argument("--bucket", required=True, help="target bucket (test buckets only)")
    parser.add_argument(
        "--prefix",
        "--key-prefix",
        dest="key_prefix",
        default="",
        help="only overwrite keys that start with this prefix",
    )
    parser.add_argument(
        "--limit",
        "--count",
        dest="limit",
        type=_positive_int,
        help="overwrite at most this many objects",
    )
    parser.add_argument(
        "--size",
        type=_positive_int,
        help=(
            "write this many bytes to every object (default: keep the original size, "
            f"at least {MIN_OVERWRITE_SIZE} bytes)"
        ),
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="list the objects that would be overwritten without writing anything",
    )
    parser.add_argument(
        "--endpoint-url",
        default=os.environ.get("AWS_ENDPOINT_URL"),
        help="S3 endpoint, for example http://localhost:4566 (default: AWS_ENDPOINT_URL)",
    )
    parser.add_argument(
        "--region",
        default=os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION"),
        help="AWS region (default: AWS_REGION or AWS_DEFAULT_REGION)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        validate_test_bucket(args.bucket)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        results = simulate_attack(
            args.bucket,
            key_prefix=args.key_prefix,
            limit=args.limit,
            size=args.size,
            dry_run=args.dry_run,
            endpoint_url=args.endpoint_url,
            region=args.region,
        )
    except (BotoCoreError, ClientError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    verb = "would overwrite" if args.dry_run else "overwrote"
    for item in results:
        print(f"{verb} {item.key} ({item.original_size} -> {item.new_size} bytes)")
    if not results:
        print(f"no objects matched in {args.bucket}")
    else:
        print(f"{verb} {len(results)} object(s) in {args.bucket}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
