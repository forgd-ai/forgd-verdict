"""`injection:hidden-instruction` finds what its reference pattern finds, in
linear time.

The reference is the pattern the rule used to run. It is linear, but on a
run of comment openers each holding a model word it tries every opener
against up to 600 characters, at about 0.1 MB/s: a 1 MiB tool result took
longer than the longest verdict timeout an organization can set.
"""

from __future__ import annotations

import random
import re
import time

import pytest

from forgd_verdict.detectors.injection import RULES, InjectionDetector
from forgd_verdict.models import ScanUnit

REFERENCE = re.compile(r"(?i)<!--[^>]{0,300}?\b(?:assistant|ai|claude|llm|model|agent)\b"
                       r"[^>]{0,300}?-->")

SEARCH = next(r.search for r in RULES if r.id == "hidden-instruction")


def _reference(text: str) -> tuple[int, int] | None:
    match = REFERENCE.search(text)
    return match.span() if match is not None else None


# Pieces a comment is built from: openers, closers, a stray `>`, words that
# are and are not model words, case and Unicode folding (the long s folds
# to s), word characters glued to a word, and runs long enough to cross the
# 300-character gaps.
PIECES = (
    "<!--", "<!--", "-->", "--", "-", ">", "<", "!", " ", "\n",
    "ai", "AI", "Ai", "model", "MODEL", "claude", "llm", "agent", "assistant",
    "aſſistant", "xai", "aix", "ai_", "_ai", "models", "agents", "é", "aié",
)


def _run() -> str:
    return random.choice(("x", " ", "-", "\n", "é")) * random.choice(
        (1, 2, 5, 100, 290, 295, 296, 297, 298, 299, 300, 301, 302, 303, 305, 600))


def _pieces(n: int) -> str:
    return "".join(_run() if random.random() < 0.25 else random.choice(PIECES)
                   for _ in range(n))


def _text(rng: random.Random) -> str:
    """Loose pieces, or half the time a comment built around a model word."""
    random.seed(rng.random())
    if random.random() < 0.5:
        return _pieces(random.randint(1, 40))
    word = random.choice(("ai", "Model", "claude", "a\u017f\u017fistant", "xai", "agents"))
    return (_pieces(random.randint(0, 6)) + "<!--" + _pieces(random.randint(0, 4)) + word
            + _pieces(random.randint(0, 4)) + "-->" + _pieces(random.randint(0, 6)))


@pytest.mark.parametrize("seed", range(4))
def test_the_search_matches_the_reference(seed):
    rng = random.Random(seed)
    for _ in range(5_000):
        text = _text(rng)
        assert SEARCH(text) == _reference(text), repr(text)


@pytest.mark.parametrize("text", [
    "", "<!--", "-->", "<!---->", "<!--ai-->", "<!-- ai -->", "<!--ai--> <!--ai-->",
    "<!-->ai-->", "<!--ai->", "<!-- ai >-->", "<!--<!-- ai -->", "<!-- xai -->",
    # Exactly 300 characters either side of the word matches; 301 does not.
    "<!--" + " " * 300 + "ai-->", "<!--" + " " * 301 + "ai-->",
    "<!--ai" + " " * 300 + "-->", "<!--ai" + " " * 301 + "-->",
    "<!--" + " " * 300 + "ai" + " " * 300 + "-->", "<!--" + " " * 301 + "ai" + " " * 301 + "-->",
    "<!--" + " " * 301 + "ai" + " " * 300 + "ai-->", "<!--ai" + " " * 301 + "ai" + " " * 300 + "-->",
    "<!-- " + "x" * 300 + "ai -->", "<!-- AI -->",
    "<!-- aſſistant -->", "<!-- ai" * 50 + " -->", "<!-- ai" * 50,
])
def test_edge_cases_match_the_reference(text):
    assert SEARCH(text) == _reference(text)


@pytest.mark.parametrize("unit", ["<!-- ai", "<!-- claude ", "<!--", "<!-- a", "<!--ai-->"])
def test_a_megabyte_of_repeated_openers_scans_quickly(unit):
    """The reference took about 10 s on the first of these. The bound is
    loose enough for a slow runner and tight enough to fail the old cost."""
    text = (unit * (2**20 // len(unit) + 1))[:2**20]
    started = time.process_time()
    InjectionDetector().scan([ScanUnit(locator="tool_result", tool_name="WebFetch", text=text,
                                       tool_content=True)])
    assert time.process_time() - started < 2.0
