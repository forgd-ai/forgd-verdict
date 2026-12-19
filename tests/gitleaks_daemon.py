"""Scan through gitleaksd in place of a `gitleaks stdin` process per scan.

With `FORGD_GITLEAKSD_BIN` naming a built `sidecar/gitleaksd`, `install()`
replaces `GitleaksDetector._run_subprocess` so that a scan which would have
started the real gitleaks CLI posts the stream to a daemon instead. Each
pytest process starts one daemon per config file, on first use, and stops
them at exit. The detector still reports `uses_daemon` False, so code that
treats the subprocess and daemon transports differently sees a subprocess.

A scan runs the CLI as before when any of these holds:

  * the test is marked `gitleaks_cli`
  * the detector's binary is not the gitleaks on PATH (a test's fake)
  * the gitleaks module's `subprocess.run` is patched
  * `redact` is set, which the daemon does not do
  * the daemon refused to start with the detector's config
"""

from __future__ import annotations

import atexit
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from forgd_verdict.detectors import gitleaks as module
from forgd_verdict.detectors.gitleaks import BASELINE_CONFIG, GitleaksDetector

BINARY = os.environ.get("FORGD_GITLEAKSD_BIN")

_run_subprocess = GitleaksDetector._run_subprocess
_subprocess_run = subprocess.run
_sockets: dict[str, str | None] = {}
_daemons: list[subprocess.Popen] = []
cli_only = False


def _start(config: str) -> str | None:
    # Not under tmp_path: macOS caps a Unix socket path at 104 bytes.
    sock = Path(tempfile.mkdtemp(prefix="gld", dir="/tmp")) / "s"
    proc = subprocess.Popen(
        [BINARY, "--socket", str(sock), "--config", config],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _daemons.append(proc)
    for _ in range(200):
        if sock.exists():
            return str(sock)
        if proc.poll() is not None:
            return None
        time.sleep(0.02)
    raise RuntimeError(f"gitleaksd did not create {sock} with --config {config}")


def _socket(detector: GitleaksDetector) -> str | None:
    if cli_only or detector._redact or module.subprocess.run is not _subprocess_run:
        return None
    on_path = shutil.which("gitleaks")
    if not on_path or detector._binary != os.path.abspath(on_path):
        return None
    config = os.path.realpath(detector._config or BASELINE_CONFIG)
    if config not in _sockets:
        _sockets[config] = _start(config) if os.path.isfile(config) else None
    return _sockets[config]


def _run_through_daemon(self: GitleaksDetector, stream: str) -> list[dict]:
    sock = _socket(self)
    if sock is None:
        return _run_subprocess(self, stream)
    return module._run_daemon(sock, stream, self._timeout_s)


@atexit.register
def _stop() -> None:
    for proc in _daemons:
        proc.terminate()
    for proc in _daemons:
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    for sock in _sockets.values():
        if sock:
            shutil.rmtree(Path(sock).parent, ignore_errors=True)


def install() -> bool:
    """Route CLI scans to gitleaksd. False when `FORGD_GITLEAKSD_BIN` is unset."""
    if not BINARY:
        return False
    if not os.access(BINARY, os.X_OK):
        raise RuntimeError(f"FORGD_GITLEAKSD_BIN={BINARY} is not an executable file")
    GitleaksDetector._run_subprocess = _run_through_daemon
    return True
