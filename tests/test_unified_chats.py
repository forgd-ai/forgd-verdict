"""A unified Chat and Cowork conversation, read from both endpoints.

The shapes follow a capture of /apps/chats/{id}/messages and
/apps/sessions/remote/{id}/messages from an organization with unified Chat
and Cowork on, taken 2026-12-16. Every value here is synthetic.
"""

from __future__ import annotations

import json
from dataclasses import replace

from conftest import FAKE_AWS_KEY, FAKE_GITHUB_TOKEN, make_policy

from forgd_verdict.compliance.ingest import chat_to_record, report_to_record
from forgd_verdict.compliance.scanner import (
    CHAT_LINK_KEYS,
    SESSION_LINK_KEYS,
    ComplianceScanner,
    link_keys,
    tool_use_ids,
)
from forgd_verdict.core import scan
from forgd_verdict.extract import chat_units, compliance_units
from forgd_verdict.store.base import SOURCE_COMPLIANCE_SCAN, FindingRow, VerdictRecord
from forgd_verdict.store.query import build_summary, merge_linked

SALT = "test-salt-unified"
MEMBER = {"id": "user_01UnifiedMember", "email_address": "member@example.com"}
SHARED_TOOL = "toolu_01SharedAbCdEfGhIjKlMnOp"
CHAT_ONLY_TOOL = "toolu_01ChatOnlyAbCdEfGhIjKl"
SESSION_ONLY_TOOL = "toolu_01SessionOnlyAbCdEfGhI"
AWS_LINE = "export AWS_ACCESS_KEY_ID=" + FAKE_AWS_KEY


def _tool_use(tool_id, command, **extra):
    return {"type": "tool_use", "id": tool_id, "name": "device_shell",
            "input": json.dumps({"command": command}), "is_error": False,
            "truncated": False, **extra}


def _tool_result(tool_id, text, truncated=False):
    return {"type": "tool_result", "tool_use_id": tool_id, "name": "device_shell",
            "content": [{"type": "text", "text": text}], "is_error": False,
            "truncated": truncated}


CHAT_LISTED = {
    "id": "claude_chat_01UnifiedAbCdEfGhIjKlMn",
    "name": "set up the deploy",
    "model": "claude-sonnet-5-5",
    "created_at": "2026-12-10T09:00:00Z",
    "updated_at": "2026-12-10T09:40:00Z",
    "deleted_at": None,
    "project_id": None,
    "tags": {},
    "user": MEMBER,
}

CHAT_MESSAGES = {
    **CHAT_LISTED,
    "first_id": "msg_1",
    "last_id": "msg_3",
    "has_more": False,
    "chat_messages": [
        {"id": "msg_1", "role": "user", "created_at": "2026-12-10T09:00:00Z",
         "content": [{"type": "text", "text": "check the deploy settings",
                      "added_as_context": False, "thinking_redacted": False,
                      "truncated": False}],
         "files": [{"id": "file_01Abc", "filename": "notes.md",
                    "mime_type": "text/markdown", "size_bytes": 120, "md5": None,
                    "created_at": "2026-12-10T09:00:00Z",
                    "purview_sensitivity_labels": {"type": "not_applicable"}}],
         "generated_files": None, "artifacts": None},
        {"id": "msg_2", "role": "assistant", "created_at": "2026-12-10T09:01:00Z",
         "content": [
             _tool_use(CHAT_ONLY_TOOL, "gh auth status", integration_name="Example Connector",
                       mcp_server_url="https://mcp.example.com/sse"),
             _tool_result(CHAT_ONLY_TOOL, "token: " + FAKE_GITHUB_TOKEN),
             _tool_use(SHARED_TOOL, "cat deploy.env", integration_name=None,
                       mcp_server_url=None),
             # The chat endpoint cuts tool output; this copy is marked truncated.
             _tool_result(SHARED_TOOL, AWS_LINE, truncated=True),
         ],
         "files": None, "generated_files": None, "artifacts": None},
        {"id": "msg_3", "role": "assistant", "created_at": "2026-12-10T09:02:00Z",
         "content": [{"type": "text", "text": "the settings file holds a key",
                      "added_as_context": False, "thinking_redacted": False,
                      "truncated": False}],
         "files": None,
         "generated_files": [{"id": "file_01Gen", "filename": "report.bin",
                              "mime_type": "application/octet-stream",
                              "size_bytes": 64, "md5": "0" * 32}],
         "artifacts": None},
    ],
}

REMOTE_SESSION = {
    "id": "cse_01UnifiedAbCdEfGhIjKlMnOp",
    "organization_uuid": "00000000-0000-4000-8000-000000000000",
    "product_surface": "cowork_remote",
    "status": "active",
    "created_at": "2026-12-10T09:00:30Z",
    "updated_at": "2026-12-10T09:41:00Z",
    "claude_project_id": None,
    "scheduled_task_id": None,
    "scheduled_task_trigger": None,
    "agent_id": None,
    "slack": None,
    "started_by_user": None,
    "user": MEMBER,
}

CONTROL_BLOCK = {
    "type": "control", "subtype": "remote_tool_call", "gate": "admitted",
    "decision": "allow", "approval_basis": "carried", "approver_credential_class": None,
    "caller_permission_mode": "default", "attested": False, "code": None,
    "decided_by": None, "host": "device-example", "outcome": None, "reason": None,
    "replay": None, "scope": None, "tool_name": "device_shell",
    "tool_use_id": SHARED_TOOL,
    "request_id": "req_01" + "AbCdEfGhIjKlMnOpQrStUv",
    "input_sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
}


def _message(mid, role, content):
    return {"id": mid, "role": role, "created_at": "2026-12-10T09:01:00Z",
            "content": content, "content_unavailable": False, "delivery": None,
            "sent_by_user_id": None}


REMOTE_MESSAGES = [
    _message("rm_1", "user", [{"type": "text", "text": "check the deploy settings",
                               "added_as_context": False, "truncated": False}]),
    _message("rm_2", "assistant", [_tool_use(SHARED_TOOL, "cat deploy.env")]),
    _message("rm_3", "control", [CONTROL_BLOCK]),
    _message("rm_4", "user", [_tool_result(SHARED_TOOL, AWS_LINE)]),
    # A subagent's call, which only the session holds.
    _message("rm_5", "assistant", [_tool_use(SESSION_ONLY_TOOL, "ls")]),
    _message("rm_6", "user", [_tool_result(SESSION_ONLY_TOOL, "deploy.env")]),
]


class Client:
    def __init__(self, sessions=(), messages=None, chats=(), chat_messages=None):
        self.sessions = list(sessions)
        self.messages = messages or {}
        self.chats = list(chats)
        self.chat_bodies = chat_messages or {}

    def list_sessions(self, family="local", **_):
        yield from (s for s in self.sessions if s["_family"] == family)

    def session_messages(self, session_id, family="local", **_):
        yield from self.messages.get(session_id, [])

    def list_chats(self, **_):
        yield from self.chats

    def chat_messages(self, chat_id, limit=None):
        return self.chat_bodies[chat_id]

    def artifact_content(self, version_id):
        raise AssertionError("no artifact here")


def _scanner(tmp_path, client):
    policy = make_policy(
        detectors={"gitleaks": {"enabled": False, "severity": "block"}},
        compliance={"state_path": str(tmp_path / "s.json"), "api_key": "sk-ant-api01-x"},
        privacy={"hash_salt": SALT},
    )
    return ComplianceScanner(policy, client=client)


def _client(local_messages=None):
    local = {**REMOTE_SESSION, "id": "clls_01LocalAbCdEfGhIjKlMn",
             "product_surface": "claude_code", "_family": "local"}
    return Client(
        sessions=[{**REMOTE_SESSION, "_family": "remote"}, local],
        messages={REMOTE_SESSION["id"]: REMOTE_MESSAGES,
                  local["id"]: local_messages or REMOTE_MESSAGES},
        chats=[CHAT_LISTED],
        chat_messages={CHAT_LISTED["id"]: CHAT_MESSAGES},
    )


def _records(tmp_path, client=None):
    scanner = _scanner(tmp_path, client or _client())
    (remote,) = list(scanner.scan_sessions("remote"))
    (chat,) = list(scanner.scan_chats())
    return (report_to_record(remote, SALT, "org-a"), chat_to_record(chat, SALT, "org-a"),
            remote, chat)


# -- link keys -------------------------------------------------------------


def test_tool_use_ids_reads_every_tool_use_block():
    assert list(tool_use_ids(CHAT_MESSAGES["chat_messages"])) == [CHAT_ONLY_TOOL, SHARED_TOOL]
    assert list(tool_use_ids(REMOTE_MESSAGES)) == [SHARED_TOOL, SESSION_ONLY_TOOL]
    assert list(tool_use_ids(None)) == []
    assert list(tool_use_ids([{"content": [{"type": "tool_use", "id": ""}, "x"]}])) == []


def test_link_keys_are_salted_sorted_and_capped():
    ids = [f"toolu_{i:04d}" for i in range(50)]
    keys = link_keys(ids, SALT, CHAT_LINK_KEYS)
    assert len(keys) == CHAT_LINK_KEYS and keys == sorted(keys)
    assert all(len(k) == 12 for k in keys)
    # The smallest keys of a subset are among the smallest of the whole set.
    assert set(link_keys(ids[:10], SALT, SESSION_LINK_KEYS)) <= set(
        link_keys(ids, SALT, SESSION_LINK_KEYS))
    assert set(link_keys(ids, "other", CHAT_LINK_KEYS)).isdisjoint(keys)
    assert not any(i in "".join(keys) for i in ids)


def test_a_chat_and_its_remote_session_carry_keys_that_meet(tmp_path):
    remote_record, chat_record, remote, chat = _records(tmp_path)
    assert set(remote.link_keys) & set(chat.link_keys)
    assert len(remote.link_keys) == 2 and len(chat.link_keys) == 2
    assert remote_record.link_keys == remote.link_keys
    assert chat_record.link_keys == chat.link_keys


def test_a_local_session_carries_no_keys(tmp_path):
    scanner = _scanner(tmp_path, _client())
    (local,) = list(scanner.scan_sessions("local"))
    assert local.link_keys == []
    assert report_to_record(local, SALT, "org-a").link_keys is None


# -- the captured shapes are read --------------------------------------------


def test_both_copies_find_the_key_and_the_chat_alone_finds_the_token(tmp_path):
    remote_record, chat_record, _, _ = _records(tmp_path)
    remote_values = {f.excerpt_hash for f in remote_record.findings}
    chat_values = {f.excerpt_hash for f in chat_record.findings}
    assert remote_values and chat_values
    assert len(remote_values & chat_values) == 1
    assert chat_values - remote_values


def test_control_blocks_hold_nothing_a_detector_reports():
    policy = make_policy()
    result = scan(compliance_units([REMOTE_MESSAGES[2]]), policy.build_detectors(
        profile="compliance"))
    assert result.findings == []


def test_chat_units_reads_the_connector_fields_and_truncated_output():
    locators = {u.locator for u in chat_units(CHAT_MESSAGES)}
    assert "msg[1].content[0].integration_name" in locators
    assert "msg[1].content[0].mcp_server_url" in locators
    assert any(loc.startswith("msg[1].content[3]") for loc in locators)


# -- counted once ------------------------------------------------------------


def _union(*records):
    return {(f.detector, f.excerpt_hash) for r in records for f in r.findings}


def test_the_conversation_is_counted_once_under_cowork(tmp_path):
    remote_record, chat_record, _, _ = _records(tmp_path)
    union = _union(remote_record, chat_record)
    assert len(union) < remote_record.findings_count + chat_record.findings_count
    summary = build_summary([remote_record, chat_record])
    assert summary.scanned_sessions == 1
    assert summary.reconciliation.scanned_sessions == 1
    rows = {r.surface: r for r in summary.surfaces}
    assert set(rows) == {"cowork"}
    assert rows["cowork"].post_hoc == 1
    assert summary.distinct_values == len({h for _, h in union})
    assert summary.total_findings == len(union)


def test_the_merged_record_keeps_the_session_and_both_findings(tmp_path):
    remote_record, chat_record, _, _ = _records(tmp_path)
    (merged,) = list(merge_linked([chat_record, remote_record]))
    assert merged.session_id == REMOTE_SESSION["id"]
    assert merged.surface == "cowork_remote"
    assert merged.findings_count == len(merged.findings)
    assert _union(merged) == _union(remote_record, chat_record)
    assert len(merged.findings) == len(_union(merged))
    assert merged.session_started_at == CHAT_LISTED["created_at"]
    assert merged.session_updated_at == REMOTE_SESSION["updated_at"]
    assert merged.action == "deny"


def _record(session_id, surface, actor, keys, findings=(), **extra):
    return VerdictRecord(source=SOURCE_COMPLIANCE_SCAN, session_id=session_id,
                         surface=surface, tenant_hash="org_a", actor_hash=actor,
                         link_keys=list(keys) or None, findings=list(findings),
                         findings_count=len(findings), **extra)


def test_records_of_different_members_are_not_merged():
    chat = _record("chat-1", "claude-ai", "user_a", ["k1"])
    session = _record("cse-1", "cowork_remote", "user_b", ["k1"])
    assert len(list(merge_linked([chat, session]))) == 2


def test_records_without_a_shared_key_are_not_merged():
    chat = _record("chat-1", "claude-ai", "user_a", ["k1"])
    session = _record("cse-1", "cowork_remote", "user_a", ["k2"])
    plain = _record("cse-2", "cowork_remote", "user_a", [])
    assert len(list(merge_linked([chat, session, plain]))) == 3


def test_a_merge_keeps_every_left_out_marker_and_any_deny():
    row = FindingRow("aws-access-key", "block", "msg[0]", "h1", None)
    chat = _record("chat-1", "claude-ai", "user_a", ["k1"], [row],
                   tiers_dropped=["unscanned:artifact"], action="deny")
    session = _record("cse-1", "cowork_remote", "user_a", ["k1", "k2"],
                      [replace(row, locator="msg[4]")], tiers_dropped=["entropy"])
    (merged,) = list(merge_linked([chat, session]))
    assert merged.session_id == "cse-1"
    assert merged.tiers_dropped == ["entropy", "unscanned:artifact"]
    assert merged.action == "deny"
    assert merged.findings == [replace(row, locator="msg[4]")]
    assert merged.link_keys == ["k1", "k2"]


def test_other_records_pass_through_unchanged():
    hook = VerdictRecord(source="inference_hook", request_id="r1", link_keys=["k1"])
    chat = _record("chat-1", "claude-ai", "user_a", ["k1"])
    assert list(merge_linked([hook, chat])) == [hook, chat]
