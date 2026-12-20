"""Splitting a test run across runners by recorded duration.

`--shard I/N` keeps the I-th of N groups. The tests named in
`tests/durations.json` are grouped longest first, each into the group with
the least recorded time so far, which depends on that file alone. A test
the file does not name goes to the group a CRC-32 of its node id picks.
Either way a test's group depends only on its node id and the file, so
runners that collect the same node ids run each test exactly once between
them.

`--shard-by file` groups whole files instead, by `tests/file-durations.json`,
so the tests of one file, and the module-scoped fixtures they share, run on
one runner. The parallel pass is split this way; the serial pass by test.

`--record-durations PATH` writes each test's setup, call and teardown time,
which is how `tests/durations.json` is made. With `--shard-by file` it
writes each file's total, which is how `tests/file-durations.json` is made.
"""

from __future__ import annotations

import json
import zlib
from pathlib import Path

DURATIONS = Path(__file__).with_name("durations.json")
FILE_DURATIONS = Path(__file__).with_name("file-durations.json")
UNITS = ("test", "file")


def unit_of(nodeid: str, by: str) -> str:
    """What `--shard-by by` groups `nodeid` under: itself, or its file."""
    return nodeid.split("::", 1)[0] if by == "file" else nodeid


def durations_path(by: str) -> Path:
    return FILE_DURATIONS if by == "file" else DURATIONS


def totals(durations: dict[str, float], by: str) -> dict[str, float]:
    """Per-test durations summed into `--shard-by by` units."""
    out: dict[str, float] = {}
    for nodeid, seconds in durations.items():
        unit = unit_of(nodeid, by)
        out[unit] = out.get(unit, 0.0) + seconds
    return out


def parse_shard(value: str) -> tuple[int, int]:
    """`"I/N"` as `(I, N)`, with 1 <= I <= N."""
    index, _, count = value.partition("/")
    try:
        i, n = int(index), int(count)
    except ValueError:
        raise ValueError(f"--shard takes I/N, not {value!r}") from None
    if not 1 <= i <= n:
        raise ValueError(f"--shard {value}: I must be between 1 and N")
    return i, n


def load_durations(path: Path = DURATIONS) -> dict[str, float]:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def plan(durations: dict[str, float], count: int) -> dict[str, int]:
    """The 1-based group of each test in `durations`, of `count`."""
    loads = [0.0] * count
    groups: dict[str, int] = {}
    for nodeid, seconds in sorted(durations.items(), key=lambda kv: (-kv[1], kv[0])):
        group = loads.index(min(loads))
        loads[group] += seconds
        groups[nodeid] = group + 1
    return groups


def shard_of(unit: str, groups: dict[str, int], count: int) -> int:
    """The 1-based group `unit`, a node id or a file, runs in: from `plan`,
    or for one it does not name, from a CRC-32 of it."""
    return groups.get(unit) or zlib.crc32(unit.encode("utf-8")) % count + 1
