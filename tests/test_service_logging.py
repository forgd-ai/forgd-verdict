"""The dashboard, connector, intake and ingest entrypoints log JSON to stderr.

Without `configure_logging`, Python's last-resort handler prints only the
message: a warning's `fields` never reach the container log, and the line is
plain text among the other services' JSON lines. `caplog` cannot see that,
because it captures the record before it is formatted, so these tests read
what was written to stderr.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys

import pytest
import yaml
from conftest import CONNECTOR_JWKS_URL
from intake_fixtures import (
    _policy,
    org_env,  # noqa: F401
)

FIELDS = {"remediation": "set something", "path": "/some/where"}


def _json_lines(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def _logs_json_to_stderr(capsys) -> None:
    """A warning logged after the entrypoint ran comes out on stderr as one
    JSON object carrying its fields, and nothing of it reaches stdout."""
    capsys.readouterr()
    logging.getLogger("forgd_verdict.test").warning(
        "probe warning", extra={"fields": FIELDS})
    out, err = capsys.readouterr()
    [line] = [j for j in _json_lines(err) if j.get("msg") == "probe warning"]
    assert line["level"] == "warning"
    assert {k: line[k] for k in FIELDS} == FIELDS
    assert "probe warning" not in out


def test_a_dashboard_render_logs_its_warning_as_json(tmp_path):
    # A subprocess: under pytest the logging state is pytest's, and the
    # point is what a real run writes.
    env = {k: v for k, v in os.environ.items() if not k.startswith("FORGD_")}
    out = subprocess.run(
        [sys.executable, "-m", "forgd_verdict.dashboard", "--render", "out.html"],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    [warning] = [j for j in _json_lines(out.stderr)
                 if j.get("msg", "").startswith("dashboard has no findings store;")]
    assert warning["level"] == "warning"
    assert warning["path"] == str(tmp_path / "findings")
    assert "FORGD_VERDICT_STORE" in warning["remediation"]
    [line] = out.stdout.splitlines()
    assert line.startswith("wrote out.html (")


def test_the_dashboard_entrypoint_logs_json_to_stderr(tmp_path, monkeypatch, capsys):
    from forgd_verdict.dashboard.__main__ import main

    monkeypatch.delenv("FORGD_VERDICT_POLICY", raising=False)
    monkeypatch.chdir(tmp_path)
    assert main(["--render", str(tmp_path / "out.html"),
                 "--store", str(tmp_path / "store")]) == 0
    _logs_json_to_stderr(capsys)


def test_the_connector_entrypoint_logs_json_to_stderr(tmp_path, monkeypatch, capsys):
    pytest.importorskip("mcp", reason="needs forgd-verdict[connector]")
    import uvicorn

    from forgd_verdict.connector.__main__ import main

    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: None)
    resource = "https://connector.example.com/mcp"
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump({"connector": {
        "enabled": True, "resource": resource, "required_scope": "findings.read",
        "auth": {"mode": "oidc_jwt", "issuer": "https://login.example.com/t/v2.0",
                 "jwks_url": CONNECTOR_JWKS_URL, "audience": resource}}}))
    assert main(["--policy", str(path), "--store", str(tmp_path / "store")]) == 0
    _logs_json_to_stderr(capsys)


def test_the_intake_entrypoint_logs_json_to_stderr(monkeypatch, capsys):
    import uvicorn

    from forgd_verdict.intake.__main__ import main

    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: None)
    policy = _policy(clients=[])
    monkeypatch.setattr("forgd_verdict.policy.load_policy", lambda *a, **k: policy)
    assert main([]) == 0
    _logs_json_to_stderr(capsys)


def test_the_ingest_job_logs_json_to_stderr(tmp_path, monkeypatch, capsys):
    from forgd_verdict.cli import main

    monkeypatch.delenv("FORGD_VERDICT_STORE", raising=False)
    path = tmp_path / "p.json"
    path.write_text(json.dumps({"server": {"csv_path": None}}))
    # Refuses for want of a store, after logging is configured.
    assert main(["--policy", str(path), "ingest"]) == 2
    _logs_json_to_stderr(capsys)
