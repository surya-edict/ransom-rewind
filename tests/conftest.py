"""Keep unit tests on moto when the shell is configured for LocalStack."""

import os

import pytest


@pytest.fixture(autouse=True)
def _ignore_aws_endpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(os.environ):
        if name == "AWS_ENDPOINT_URL" or name.startswith("AWS_ENDPOINT_URL_"):
            monkeypatch.delenv(name)
