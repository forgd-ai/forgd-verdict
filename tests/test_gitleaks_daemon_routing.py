"""The suite's gitleaksd routing (tests/gitleaks_daemon.py).

Skipped unless `FORGD_GITLEAKSD_BIN` is set; CI sets it in the suite job
and fails when these tests skip.
"""

from __future__ import annotations

import shutil
import subprocess

import gitleaks_daemon
import pytest
from conftest import GITLEAKS_FIXTURES

from forgd_verdict.detectors import GitleaksDetector
from forgd_verdict.detectors import gitleaks as module
from forgd_verdict.models import ScanUnit

pytestmark = [
    pytest.mark.skipif(not gitleaks_daemon.BINARY, reason="FORGD_GITLEAKSD_BIN is not set"),
    pytest.mark.skipif(not shutil.which("gitleaks"), reason="needs gitleaks"),
]

UNITS = [ScanUnit("m[0]", None, f"token {GITLEAKS_FIXTURES['gitlab-pat']}")]


def _spawned(monkeypatch) -> list:
    """Records each process the gitleaks module starts, without patching
    `module.subprocess.run`, which would itself turn the routing off."""
    started = []
    real = subprocess.Popen.__init__

    def init(self, args, *a, **kw):
        started.append(args)
        real(self, args, *a, **kw)

    monkeypatch.setattr(subprocess.Popen, "__init__", init)
    return started


def test_a_scan_goes_to_the_daemon(monkeypatch):
    det = GitleaksDetector()
    assert gitleaks_daemon._socket(det)
    started = _spawned(monkeypatch)
    assert det.scan(UNITS)
    assert not started


@pytest.mark.gitleaks_cli
def test_a_marked_test_scans_with_the_cli(monkeypatch):
    det = GitleaksDetector()
    assert gitleaks_daemon._socket(det) is None
    started = _spawned(monkeypatch)
    assert det.scan(UNITS)
    assert [a[1] for a in started] == ["stdin"]


def test_a_fake_binary_or_redact_scans_with_the_cli():
    assert gitleaks_daemon._socket(GitleaksDetector(redact=True)) is None
    assert gitleaks_daemon._socket(GitleaksDetector(binary=shutil.which("true"))) is None


def test_a_patched_subprocess_run_scans_with_the_cli(monkeypatch):
    monkeypatch.setattr(module.subprocess, "run", lambda *a, **kw: None)
    assert gitleaks_daemon._socket(GitleaksDetector()) is None


def test_both_transports_agree_on_the_routed_fixture():
    det = GitleaksDetector()
    routed = det.scan(UNITS)
    gitleaks_daemon.cli_only = True
    cli = det.scan(UNITS)
    assert [(f.detector, f.locator, f.start, f.end) for f in routed] == \
        [(f.detector, f.locator, f.start, f.end) for f in cli]
