"""A collector policy, an OTLP export carrying a seeded secret, its auth header,
and what the collector stored, for the collector tests."""

from __future__ import annotations

import json

from otlp_payloads import RESOURCE, logs_json

from forgd_verdict.policy import Policy, load_policy

TOKEN = "otel-token-for-the-tests-only"
ORG = "org-abc"
SEEDED = "AKIAIOSFODNN7EXAMPLE"


def make_policy(**otel_overrides):
    raw = json.loads(json.dumps(load_policy("policy.yaml").raw, default=str))
    raw["otel"].update(
        {"orgs": [{"id": ORG, "label": "primary", "token": TOKEN}], **otel_overrides}
    )
    return Policy(raw=raw)


def code_batch(prompt: str = f"deploy with {SEEDED}"):
    return logs_json(
        [
            {
                "attributes": {
                    "event.name": "claude_code.user_prompt",
                    "prompt": prompt,
                    "session.id": "sess-1",
                    "prompt.id": "turn-1",
                    "user.email": "someone@example.com",
                },
                "body": "",
            }
        ],
        RESOURCE,
    )


def auth(extra: dict | None = None) -> dict:
    return {"authorization": f"Bearer {TOKEN}",
            "content-type": "application/json", **(extra or {})}


def stored(collector):
    collector.sink.close()
    return list(collector.sink.store.read_verdicts())
