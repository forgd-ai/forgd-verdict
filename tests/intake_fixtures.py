"""An intake app on a fleet policy with a filesystem store, and the tokens,
headers and NDJSON records the intake tests post to it."""

from __future__ import annotations

import pytest

from forgd_verdict.intake.app import Intake
from forgd_verdict.policy import DEFAULT_POLICY, Policy, _deep_merge
from forgd_verdict.store import LocalFileStore
from forgd_verdict.store.base import (
    SOURCE_CODE_HOOK,
    FindingRow,
    VerdictRecord,
)

SALT = "s"
# Set through the environment, as a deployment would.
ORG_PROD = "org-prod-fixture"
ORG_DEV = "org-dev-fixture"
FLEET_TOKEN = "fleet-token-current-0123456789abcdef"
FLEET_TOKEN_OLD = "fleet-token-previous-0123456789abcdef"
ALICE_TOKEN = "intake-token-for-alice-0123456789"
AGENT_TOKEN = "intake-token-for-agent-0123456789"
DEVICE_HEADER = "x-forgd-device"


@pytest.fixture(autouse=True)
def org_env(monkeypatch):
    monkeypatch.setenv("FORGD_ORG_ID_PROD", ORG_PROD)
    monkeypatch.setenv("FORGD_ORG_ID_DEV", ORG_DEV)
    monkeypatch.setenv("FORGD_INTAKE_FLEET_TOKEN", FLEET_TOKEN)
    monkeypatch.setenv("FORGD_INTAKE_FLEET_TOKEN_PREVIOUS", FLEET_TOKEN_OLD)


ORGS_BOTH = [{"id": "$FORGD_ORG_ID_PROD", "label": "Prod"},
             {"id": "$FORGD_ORG_ID_DEV", "label": "Dev"}]


def _fleet(name="corp-laptops", tokens=("$FORGD_INTAKE_FLEET_TOKEN",),
           org="$FORGD_ORG_ID_PROD", **kw) -> dict:
    return {"name": name, "tokens": list(tokens), "org": org, **kw}


def _policy(*, orgs=ORGS_BOTH, fleet=None, clients=None, **intake) -> Policy:
    cfg: dict = {"fleet": [_fleet()] if fleet is None else fleet,
                 "clients": clients or []}
    cfg.update(intake)
    return Policy(raw=_deep_merge(DEFAULT_POLICY, {
        "orgs": orgs, "intake": cfg, "privacy": {"hash_salt": SALT}}))


def _app(tmp_path, policy: Policy) -> Intake:
    return Intake(policy, store=LocalFileStore(tmp_path / "store", instance="t"))


def _rec(**kw) -> VerdictRecord:
    return VerdictRecord(
        source=SOURCE_CODE_HOOK,
        observed_at="2026-09-20T10:00:00Z",
        surface="claude-code-local",
        action="deny",
        findings=[FindingRow("regex:aws-access-key", "block", "cmd", "h1")],
        findings_count=1,
        **kw,
    )


def _ndjson(*records) -> bytes:
    return ("\n".join(r.to_json() for r in records) + "\n").encode()


def _headers(token: str, device: str | None = None) -> dict:
    h = {"authorization": f"Bearer {token}",
         "content-type": "application/x-ndjson"}
    if device is not None:
        h[DEVICE_HEADER] = device
    return h


def _stored(app) -> list[VerdictRecord]:
    app.flush()
    return list(app.store.read_verdicts())
