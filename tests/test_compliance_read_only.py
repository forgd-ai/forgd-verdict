"""The Compliance and Managed Agents clients only ever read.

The Access Key may hold more scopes than the adapter needs, and the
deployment guide asks operators never to grant `delete:compliance_user_data`.
Nothing in the client should depend on that advice being followed: every
request it can send is a GET with no body.
"""

from __future__ import annotations

import ast
import inspect
import io
import json
from collections.abc import Iterator
from pathlib import Path

import pytest

from forgd_verdict.compliance.client import ComplianceClient
from forgd_verdict.managed.client import ManagedAgentsClient

SRC = Path(__file__).resolve().parents[1] / "src" / "forgd_verdict"
CLIENT_SOURCES = [SRC / "compliance" / "client.py", SRC / "managed" / "client.py"]

_KEY = "test-" + "access-" + "key"  # gitleaks:allow


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _RecordingOpener:
    """Answers every request with an empty last page and records it."""

    def __init__(self) -> None:
        self.requests: list = []

    def open(self, request, timeout=None):
        self.requests.append(request)
        return _Response(json.dumps({"data": [], "has_more": False}).encode())


def _public_methods(cls) -> list[str]:
    return sorted(
        name for name, member in inspect.getmembers(cls, inspect.isfunction)
        if not name.startswith("_")
    )


def _call(method) -> None:
    """Call with a placeholder for each required argument; drain a generator."""
    args = [
        "x" for p in inspect.signature(method).parameters.values()
        if p.default is inspect.Parameter.empty
        and p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
    ]
    out = method(*args)
    if isinstance(out, Iterator):
        for _ in out:
            pass


@pytest.mark.parametrize("cls", [ComplianceClient, ManagedAgentsClient],
                         ids=lambda c: c.__name__)
def test_every_public_method_sends_only_bodiless_gets(cls):
    client = cls(_KEY, per_minute=10**9)
    opener = _RecordingOpener()
    client._opener = opener
    methods = _public_methods(cls)
    assert "get" in methods
    for name in methods:
        before = len(opener.requests)
        _call(getattr(client, name))
        assert len(opener.requests) > before, f"{name} sent nothing; the check did not run"
    for request in opener.requests:
        assert request.get_method() == "GET", request.full_url
        assert request.data is None, request.full_url


def test_no_client_source_builds_a_request_that_is_not_a_get():
    """A new endpoint added beside `get` with its own Request is caught here
    even before a test calls it."""
    for path in CLIENT_SOURCES:
        for node in ast.walk(ast.parse(path.read_text())):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "attr", None) or getattr(node.func, "id", None)
            if name == "Request":
                kw = {k.arg: k.value for k in node.keywords}
                assert isinstance(kw.get("method"), ast.Constant) \
                    and kw["method"].value == "GET", f"{path.name}:{node.lineno}"
                assert "data" not in kw and len(node.args) == 1, f"{path.name}:{node.lineno}"
            if name in ("urlopen", "post", "put", "patch", "delete"):
                pytest.fail(f"{path.name}:{node.lineno} calls {name}")
