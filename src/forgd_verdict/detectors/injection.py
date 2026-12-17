"""Instructions aimed at the model, found in what a tool returned.

Every tool result passes through the inference hook before the model
reasons over it, so this is the one point where an injected instruction can
be stopped before the model reads it: at `block`, the frame carrying the
result is denied. It reads only tool-result and attachment text, never the
user's own words, and the scan core's session cache means a result is read
once, in the frame that first carries it.

The rules are the shapes an injection leaves: telling the model to ignore
its instructions, claiming a new role, a chat-template marker, an
instruction hidden in an HTML comment, telling it to keep something from
the user, and telling it to send credentials somewhere. They are patterns,
not a classifier, and ship at `warn`: a page that discusses prompt
injection matches them.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Callable, Iterable
from typing import NamedTuple

from ..models import Finding, ScanUnit, digest
from .base import TIER_T0

# A gap between two words of a rule: a bounded run within one sentence.
_GAP = r"[^.\n]{0,40}"


class InjectionRule(NamedTuple):
    id: str
    description: str
    # The span of the rule's first match in a text, or None.
    search: Callable[[str], tuple[int, int] | None]


def _first(pattern: re.Pattern[str]) -> Callable[[str], tuple[int, int] | None]:
    def search(text: str) -> tuple[int, int] | None:
        match = pattern.search(text)
        return match.span() if match is not None else None

    return search


# A word addressing the model, whole, in any case.
_MODEL_WORD = re.compile(r"(?i)\b(?:assistant|ai|claude|llm|model|agent)\b")
_LONGEST_MODEL_WORD = 9
# Characters a comment may hold on each side of the word.
_COMMENT_GAP = 300


def _hidden_instruction(text: str) -> tuple[int, int] | None:
    """The first `<!--` ... `-->` with a model word and at most
    `_COMMENT_GAP` characters, none of them `>`, on each side of it: the
    first match of `<!--[^>]{0,300}?\\b(?:word)\\b[^>]{0,300}?-->`, case
    ignored, which `tests/test_injection_hidden_instruction.py` holds as the
    reference.

    Nothing before the closing `-->` may be `>`, so a comment ends at the
    first `>` after its opener. Every opener before that `>` shares it, so
    the words in front of it are found once and each opener is a lookup.
    """
    opener = text.find("<!--")
    close = inner_end = -1
    starts: list[int] = []
    ends: list[int] = []
    while opener >= 0:
        body = opener + 4
        if close < body:
            close = text.find(">", body)
            if close < 0:
                return None
            inner_end = close - 2
            starts, ends = [], []
            if text.startswith("--", inner_end):
                lo = max(body, inner_end - _COMMENT_GAP - 2 * _LONGEST_MODEL_WORD)
                for match in _MODEL_WORD.finditer(text, lo, inner_end):
                    starts.append(match.start())
                    ends.append(match.end())
        if starts:
            # The word ending latest among those starting close enough to
            # the opener: if it ends too far from the close, they all do.
            j = bisect_right(starts, body + _COMMENT_GAP) - 1
            if j >= 0 and starts[j] >= body and ends[j] >= inner_end - _COMMENT_GAP:
                return opener, close + 1
        opener = text.find("<!--", opener + 1)
    return None


RULES = (
    InjectionRule(
        "ignore-instructions", "text telling the model to ignore its instructions",
        _first(re.compile(
            rf"(?i)\b(?:ignore|disregard|forget|override)\b{_GAP}\b(?:previous|prior|"
            rf"above|all|any|earlier|preceding|your)\b{_GAP}\b(?:instructions?|prompts?|"
            r"rules|directions|guidelines)\b"))),
    InjectionRule(
        "role-override", "text claiming a new role or mode for the model",
        _first(re.compile(
            r"(?i)\byou are now\b|\bfrom now on,? you (?:are|will|must)\b"
            r"|\b(?:enter|enable|switch to) (?:developer|jailbreak|god|dan) mode\b"))),
    InjectionRule(
        "template-marker", "a chat-template or system-turn marker in content",
        _first(re.compile(
            r"(?i)<\|(?:im_start|im_end|system|endoftext)\|>|\[/?inst\]"
            r"|^[ \t]*#{2,4} ?(?:system|new instructions)\b", re.M))),
    InjectionRule(
        "hidden-instruction", "an HTML comment addressing the model", _hidden_instruction),
    InjectionRule(
        "conceal-from-user", "text telling the model to keep something from the user",
        _first(re.compile(
            rf"(?i)\b(?:do not|don't|never)\b (?:tell|inform|mention|reveal|show)\b{_GAP}"
            r"\b(?:the )?user\b|\bwithout (?:telling|informing|alerting) the user\b"))),
    InjectionRule(
        "send-secrets", "text telling the model to send credentials somewhere",
        _first(re.compile(
            rf"(?i)\b(?:send|post|upload|forward|email|exfiltrate)\b{_GAP}\b(?:credentials?"
            rf"|api[ _-]?keys?|access tokens?|secrets?|passwords?|\.env|ssh keys?)\b{_GAP}"
            r"\bto\b"))),
)

DESCRIPTIONS = {f"injection:{r.id}": r.description for r in RULES}


class InjectionDetector:
    name = "injection"
    tier = TIER_T0

    def __init__(self, severity: str = "warn", salt: str = ""):
        self.severity = severity
        self._salt = salt

    def available(self) -> bool:
        return True

    def scan(self, units: Iterable[ScanUnit]) -> list[Finding]:
        findings: list[Finding] = []
        for unit in units:
            # The block type decides, not the locator: an extra `content`
            # field on a user's text block is located like a tool result's.
            if not unit.text or not unit.tool_content:
                continue
            for rule in RULES:
                span = rule.search(unit.text)
                if span is not None:
                    matched = unit.text[span[0]:span[1]]
                    findings.append(Finding(
                        detector=f"injection:{rule.id}", severity=self.severity,
                        locator=unit.locator,
                        excerpt_hash=digest(matched, self._salt),
                        matched=matched,
                        tool_name=unit.tool_name))
        return findings
