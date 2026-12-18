"""A dashboard with admins on: a signed-in admin's token, the form key, and the
calls the admin tests make."""

from __future__ import annotations

import json
import time
from urllib.parse import urlencode

import pytest
from conftest import DETECTORS, OVERRIDES_KEY
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402

from forgd_verdict.dashboard.admin import AdminConfig
from forgd_verdict.dashboard.app import Dashboard
from forgd_verdict.dashboard.auth import AuthConfig
from forgd_verdict.entitlements import MODE_OIDC_JWT, Principal
from forgd_verdict.overrides import (
    ACTION_INIT,
    KEY_MODE,
    Change,
    RuntimeOverrides,
    apply_change,
    parse_state,
)
from forgd_verdict.store import LocalFileStore

jwt = pytest.importorskip("jwt", reason="needs forgd-verdict[dashboard]")
ISSUER = "https://login.example/v2.0"
AUDIENCE = "api://forgd-dashboard"
ORIGIN = "https://dash.example.com"
KEY = "k" * 40
HEADER = "authorization"


@pytest.fixture(scope="module")
def pem():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key, key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption())


def _token(pem, **claims):
    body = {"iss": ISSUER, "aud": AUDIENCE, "sub": "user-1", "preferred_username": "dana",
            "groups": ["forgd-operators"], "exp": int(time.time()) + 600,
            "iat": int(time.time()) - 10}
    body.update(claims)
    return "Bearer " + jwt.encode({k: v for k, v in body.items() if v is not None},
                                  pem[1], algorithm="RS256")


@pytest.fixture
def auth(pem, monkeypatch):
    cfg = AuthConfig.parse({"mode": MODE_OIDC_JWT, "header": HEADER,
                            "jwks_url": "https://example.invalid/keys",
                            "issuer": ISSUER, "audience": AUDIENCE})

    class _Signing:
        key = pem[0].public_key()

    class _Client:
        def get_signing_key_from_jwt(self, _token):
            return _Signing()

    monkeypatch.setattr(cfg, "_keys", lambda *_: _Client())
    return cfg


def _admins(auth, **raw):
    return AdminConfig.parse({"groups": [{"group": "forgd-operators"}],
                              "allowed_origins": [ORIGIN], "form_key": KEY, **raw}, auth)


@pytest.fixture
def store(tmp_path):
    return LocalFileStore(tmp_path / "s", instance="t")


def _init(store):
    apply_change(store, {"name": "ops"}, Change(ACTION_INIT), detectors=DETECTORS, signing_key=OVERRIDES_KEY)


def _app(store, auth, admins=True, baseline="observe"):
    overrides = RuntimeOverrides(store, "dashboard", baseline={KEY_MODE: baseline})
    overrides.refresh()
    return Dashboard(store, auth=auth, admins=_admins(auth) if admins else None,
                     overrides=overrides, baseline_mode=baseline)


async def _call(app, method, path, headers=None, body=b"", query=b""):
    sent = []
    chunks = [body]

    async def receive():
        return {"type": "http.request", "body": chunks.pop(0) if chunks else b"",
                "more_body": False}

    async def send(msg):
        sent.append(msg)

    raw = [(k.encode(), v.encode()) for k, v in (headers or {}).items()]
    await app({"type": "http", "method": method, "path": path, "query_string": query,
               "headers": raw}, receive, send)
    start = next(m for m in sent if m["type"] == "http.response.start")
    out = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return start["status"], dict(start["headers"]), out


def _principal(**kw):
    return Principal(name="dana", groups=("forgd-operators",), issuer=ISSUER,
                     subject="user-1", **kw)


def _form(app, action, key, value, revision=0, principal=None, issued=None):
    token = app.admins.mint(principal or _principal(), action, key, value, revision,
                            issued if issued is not None else int(time.time()))
    return urlencode({"action": action, "key": key, "value": value, "token": token}).encode()


def _headers(pem, **extra):
    base = {HEADER: _token(pem), "origin": ORIGIN,
            "content-type": "application/x-www-form-urlencoded"}
    base.update(extra)
    return {k: v for k, v in base.items() if v is not None}


def _mode(store):
    found = store.read_control()
    return parse_state(found.body).value(KEY_MODE) if found.status == "ok" else None


def _logged(caplog) -> str:
    return caplog.text + json.dumps([getattr(r, "fields", {}) for r in caplog.records], default=str)


def _refusals(caplog) -> list[dict]:
    return [r.fields for r in caplog.records if r.getMessage() == "dashboard admin action refused"]
