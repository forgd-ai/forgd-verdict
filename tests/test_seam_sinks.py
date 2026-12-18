"""A secret split across the seam between two adjacent values, on the way
to a sink and into the store.

A finding on a seam masks a value only when its match lies in that value or
crosses the join into it: a clean value beside it is unchanged, and a token
split across two values is masked on both sides, even when one side also
holds the whole token or a multi-line crossing leaves its span unusable.
"""

from __future__ import annotations

import json
import shutil

import pytest
from conftest import GITLEAKS_FIXTURES

from forgd_verdict.budget import Budget
from forgd_verdict.core import scan
from forgd_verdict.detectors.gitleaks import GitleaksDetector
from forgd_verdict.detectors.t0_regex import T0RegexDetector
from forgd_verdict.extract import frame_units
from forgd_verdict.otel.collect import collect
from forgd_verdict.otel.extract import records_units
from forgd_verdict.otel.payload import OtelRecord
from forgd_verdict.sink import redact
from forgd_verdict.sink.base import SinkConfig
from forgd_verdict.sink.factory import emitted_ids

pytestmark = pytest.mark.skipif(not shutil.which("gitleaks"),
                                reason="gitleaks binary not installed")

TOKEN = GITLEAKS_FIXTURES["shopify-access-token"]
SESSION = "sess-abcdefgh-01"
SALT = "seam-identity-test-salt"


def _detectors():
    gl = GitleaksDetector()
    assert gl.available() and not gl.uses_daemon
    return [T0RegexDetector(), gl]


def _record(session: str, request: str) -> OtelRecord:
    return OtelRecord(kind="log", name="claude_code.user_prompt",
                      attributes={"session.id": session, "request_id": request,
                                  "prompt": "hello there"},
                      resource={"service.name": "claude-code"})


def _redacted(record: OtelRecord):
    detectors = _detectors()
    result = scan(records_units([record]), detectors, Budget(60_000))
    config = SinkConfig(name="s", endpoint="https://collector.test")
    plan = redact.RedactionPlan.build(config, emitted_ids(detectors))
    (event,) = redact.redact_events([record], redact.index_findings(result.findings), plan,
                                    config, surface="claude-code", org="o",
                                    observed_at="2026-10-06T00:00:00Z", detectors=detectors)
    return event


def test_a_seam_into_the_next_identity_value_leaves_a_clean_one_unchanged():
    event = _redacted(_record(SESSION, TOKEN))
    assert event.attributes["session.id"] == SESSION
    assert TOKEN not in json.dumps(event.attributes)
    assert event.attributes["request_id"].startswith("[redacted:")


def test_a_token_split_across_two_identity_values_masks_both():
    cut = 19
    event = _redacted(_record(TOKEN[:cut], TOKEN[cut:]))
    assert event.attributes["session.id"].startswith("[redacted:")
    assert event.attributes["request_id"].startswith("[redacted:")


def test_the_collector_stores_a_clean_session_beside_a_seamed_token():
    out, _ = collect([_record(SESSION, TOKEN)], _detectors(), budget_ms=60_000, salt=SALT,
                     org_id="org-a")
    (record,) = out
    assert record.session_id == SESSION
    assert TOKEN not in record.to_json()
    assert record.findings_count >= 1


def _content(first: str, second: str) -> OtelRecord:
    return OtelRecord(kind="log", name="claude_code.api_request",
                      attributes={"prompt": first, "response": second},
                      resource={"service.name": "claude-code"})


def test_a_seam_into_the_next_content_value_leaves_a_clean_one_unchanged():
    clean = "plain words only here"
    event = _redacted(_content(clean, f"use {TOKEN} please"))
    assert event.attributes["prompt"] == clean
    assert TOKEN not in json.dumps(event.attributes)


def test_a_token_split_across_two_content_values_masks_both():
    cut = 19
    event = _redacted(_content(f"see {TOKEN[:cut]}", f"{TOKEN[cut:]} ok"))
    assert TOKEN[:cut] not in event.attributes["prompt"]
    assert TOKEN[cut:] not in event.attributes["response"]


# --- a token beside its own fragments ---------------------------------------------

T = "shpat_" + "a1b2c3d4e5f60718293a4b5c6d7e8f90"
CLEAN = "request-plain-01"
CUTS = (10, 19, 30)
# A cut the bare split yields no finding at, but whose right side holds
# the whole token.
LEFT_CUTS = (*CUTS, 37)
# At these cuts neither side nor the seam yields a finding.
NO_FINDING_CUTS = (3, 6)


STORED_FINDING_FIELDS = {"detector", "severity", "locator", "excerpt_hash", "tool_name"}


def _out(record):
    """(forwarded attributes as JSON, stored record as JSON, forwarded
    attributes), after checking no stored finding carries a span."""
    event = _redacted(record)
    (stored,), _ = collect([record], _detectors(), budget_ms=60_000, salt="x", org_id="o")
    stored_json = stored.to_json()
    for finding in json.loads(stored_json)["findings"]:
        assert set(finding) == STORED_FINDING_FIELDS
    return json.dumps(event.attributes), stored_json, event.attributes


def _assert_absent(fragment, record):
    forwarded, stored, _ = _out(record)
    assert fragment not in forwarded
    assert fragment not in stored


@pytest.mark.parametrize("cut", LEFT_CUTS)
def test_a_left_fragment_beside_a_right_fragment_and_whole_token_is_masked(cut):
    _assert_absent(T[:cut], _record(T[:cut], f"{T[cut:]} {T}"))


@pytest.mark.parametrize("cut", LEFT_CUTS)
def test_a_left_content_fragment_beside_a_right_fragment_and_whole_token_is_masked(cut):
    _assert_absent(T[:cut], _content(f"see {T[:cut]}", f"{T[cut:]} {T}"))


@pytest.mark.parametrize("cut", CUTS)
def test_a_right_fragment_beside_a_whole_token_and_left_fragment_is_masked(cut):
    _assert_absent(T[cut:], _record(f"{T} {T[:cut]}", T[cut:]))


@pytest.mark.parametrize("cut", CUTS)
def test_a_right_content_fragment_beside_a_whole_token_and_left_fragment_is_masked(cut):
    _assert_absent(T[cut:], _content(f"see {T} {T[:cut]}", f"{T[cut:]} ok"))


@pytest.mark.parametrize("cut", NO_FINDING_CUTS)
@pytest.mark.xfail(strict=True, reason=(
    "the left value is under MIN_SCAN_CHARS, so it is no scan unit and no seam "
    "joins it to the right: it goes out raw"))
def test_a_short_left_fragment_beside_a_right_fragment_and_whole_token_is_masked(cut):
    _assert_absent(T[:cut], _record(T[:cut], f"{T[cut:]} {T}"))


@pytest.mark.xfail(strict=True, reason=(
    "the right value is the secret's whole 32-hex body, a _PLAIN_IDENTITY, and the "
    "left is under MIN_SCAN_CHARS: neither value becomes a scan unit, so the body "
    "goes out raw"))
def test_an_identity_split_after_the_prefix_is_masked():
    _assert_absent(T[6:], _record(T[:6], T[6:]))


@pytest.mark.xfail(strict=True, reason=(
    "the left value is under MIN_SCAN_CHARS, so it is no scan unit and no seam "
    "joins it to the right, the secret's whole 32-hex body, which goes out raw"))
def test_a_content_split_after_the_prefix_is_masked():
    _assert_absent(T[6:], _content(T[:6], T[6:]))


@pytest.mark.xfail(strict=True, reason=(
    "the left value is under MIN_SCAN_CHARS, so it is no scan unit and no seam "
    "joins it to the right: the right fragment goes out beside the masked whole token"))
def test_a_right_content_fragment_beside_a_short_left_fragment_is_masked():
    _assert_absent(T[3:], _content(f"see {T[:3]}", f"{T[3:]} {T}"))


def test_a_content_prefix_beside_the_body_and_whole_token_is_masked():
    _assert_absent(T[:6], _content(f"see {T[:6]}", f"{T[6:]} {T}"))
    _assert_absent(T[6:], _content(f"see {T[:6]}", f"{T[6:]} {T}"))


def test_a_clean_session_beside_a_token_is_unchanged():
    record = _record(SESSION, T)
    forwarded, stored, attributes = _out(record)
    assert attributes["session.id"] == SESSION
    assert json.loads(stored)["session_id"] == SESSION
    assert T not in forwarded and T not in stored


def test_a_token_in_the_session_masks_only_the_session():
    forwarded, stored, attributes = _out(_record(T, CLEAN))
    assert attributes["request_id"] == CLEAN
    assert T not in forwarded and T not in stored


def test_a_token_in_the_request_id_masks_only_the_request_id():
    forwarded, stored, attributes = _out(_record(SESSION, T))
    assert attributes["session.id"] == SESSION
    assert attributes["request_id"].startswith("[redacted:")
    assert T not in forwarded and T not in stored


def test_a_token_in_one_content_value_masks_only_that_value():
    clean = "plain words only here"
    forwarded, _, attributes = _out(_content(f"use {T} please", clean))
    assert attributes["response"] == clean
    assert T not in forwarded
    forwarded, _, attributes = _out(_content(clean, f"use {T} please"))
    assert attributes["prompt"] == clean
    assert T not in forwarded


# --- multi-line crossings whose own span is unusable -------------------------------
# A seam finding whose span is unusable is ignored when another finding of the
# same detector and excerpt on that seam has one, so its sides come from that
# other occurrence.

S = "Zx9Qw3Rt7Yp2Lm5Kv8Hj"          # synthetic generic-api-key value
H = "00000000-1111-2222-3333-444444444444"  # patterned heroku-api-key value


def test_generic_key_right_fragment_beside_multiline_crossing_is_masked():
    event = _redacted(_content(f"api_key = {S} and api_key =\n{S[:8]}",
                               f"{S[8:]} more text"))
    assert S[8:] not in json.dumps(event.attributes), event.attributes


def test_heroku_key_right_fragment_beside_multiline_crossing_is_masked():
    event = _redacted(_content(f"heroku_key = {H} also heroku_key =\n{H[:10]}",
                               f"{H[10:]} more"))
    assert H[10:] not in json.dumps(event.attributes), event.attributes


def test_identity_right_fragment_beside_multiline_crossing_is_masked():
    forwarded, stored, _ = _out(_record(f"heroku_key = {H} also heroku_key =\n{H[:10]}",
                                        f"{H[10:]} more"))
    assert H[10:] not in forwarded, forwarded
    assert H[10:] not in stored, stored


def test_key_path_right_fragment_beside_multiline_crossing_stays_off_locators():
    """Same root cause in `_crossings`: the right half of the split secret is
    a JSON key, and a finding under that key keeps it in its locator."""
    inp = {"a": f"api_key = {S} and api_key =\n{S[:8]}", S[8:]: f"see {T}"}
    msgs = [{"role": "user", "content": "hi"},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_1",
                                               "name": "Bash", "input": inp}]}]
    result = scan(frame_units(msgs), _detectors(), Budget(60_000))
    locators = [f.to_log()["locator"] for f in result.findings]
    assert not any(S[8:] in loc for loc in locators), locators
