"""Terraform source read as text: the blocks, nested blocks and attributes of
a .tf file, found by bracket matching rather than an HCL parser."""

from __future__ import annotations

import re


def _close(text: str, i: int, open_: str, close: str) -> int:
    """Index just past the bracket matching text[i], skipping quoted strings
    (which hold `${...}`) and comments."""
    depth, n, start = 0, len(text), i
    while i < n:
        c = text[i]
        if c == '"':
            i += 1
            while text[i] != '"':
                i += 2 if text[i] == "\\" else 1
        elif c == "#" or text.startswith("//", i):
            i = text.index("\n", i)
        elif c == open_:
            depth += 1
        elif c == close:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    raise AssertionError(f"unbalanced {open_} at index {start}")


def _blocks(body: str) -> list[tuple[str, list[str], str]]:
    """The blocks directly inside `body`: (type, labels, inner text)."""
    out, i = [], 0
    header = re.compile(r'^\s*(\w+)((?:\s+"[^"]*")*)\s*\{', re.M)
    while True:
        m = header.search(body, i)
        if m is None:
            return out
        end = _close(body, m.end() - 1, "{", "}")
        out.append((m.group(1), re.findall(r'"([^"]*)"', m.group(2)), body[m.end():end - 1]))
        i = end


def _walk(body: str, kind: str) -> list[str]:
    """Every block of type `kind` at any depth."""
    found = []
    for k, _, inner in _blocks(body):
        if k == kind:
            found.append(inner)
        found.extend(_walk(inner, kind))
    return found


def _top_level(body: str) -> str:
    """`body` with every nested block removed, leaving its own attributes."""
    for _, _, inner in _blocks(body):
        body = body.replace("{" + inner + "}", "{}", 1)
    return body


def _attr(body: str, name: str) -> str | None:
    m = re.search(rf"^\s*{name}\s*=\s*(.+)$", _top_level(body), re.M)
    return m.group(1).strip() if m else None


def _bracket(body: str, name: str) -> str:
    """The text of `name = [ ... ]` inside `body`."""
    m = re.search(rf"\b{name}\s*=\s*\[", body)
    assert m, f"no {name} list"
    return body[m.end():_close(body, m.end() - 1, "[", "]") - 1]
