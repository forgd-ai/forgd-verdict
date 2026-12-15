"""Inference-hook file frames (`type: "file"`) and the file text reader."""

from __future__ import annotations

import base64
import io
import json
import zipfile

import pytest
from conftest import FAKE_AWS_KEY, WHSEC, ASGIClient, frame, make_policy, sign

from forgd_verdict import filecontent
from forgd_verdict.extract import file_frame_units
from forgd_verdict.filecontent import file_text, printable_runs, xml_attributes, xml_text
from forgd_verdict.models import UNSCANNED_FILE
from forgd_verdict.server.app import VerdictServer

KEY_LINE = f"aws_access_key_id = {FAKE_AWS_KEY}"


def _zip(members: dict[str, bytes | str], method=zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as z:
        for name, data in members.items():
            z.writestr(name, data)
    return buf.getvalue()


def _docx(body_xml: str, **extra: bytes | str) -> bytes:
    return _zip({"[Content_Types].xml": "<Types/>",
                 "word/document.xml": f"<w:document><w:body>{body_xml}</w:body></w:document>",
                 **extra})


def file_frame(content: dict | None = None, **file_fields) -> dict:
    body = frame(type="file", file={
        "file_name": "notes.txt", "media_type": "text/plain", "size_bytes": 100,
        "sensitivity_labels": {"type": "not_applicable"},
        "content": content if content is not None else {"type": "not_sent",
                                                         "reason": "not_enabled"},
        **file_fields})
    del body["messages"], body["model"]
    return body


def b64(raw: bytes) -> dict:
    return {"type": "base64", "data": base64.b64encode(raw).decode()}


def _texts(raw: bytes) -> str:
    return "\n".join(text for _, text in file_text(raw).parts)


@pytest.fixture
def policy(tmp_path):
    return make_policy(
        detectors={"gitleaks": {"enabled": False, "severity": "block"}},
        server={"mode": "enforce", "secrets": [WHSEC],
                "csv_path": str(tmp_path / "t.csv"), "archive_dir": str(tmp_path / "a")})


async def _post(policy, body: dict, rows: list | None = None):
    server = VerdictServer(policy)
    if rows is not None:
        server.sink.submit = lambda row, findings: rows.append((row, findings))
    try:
        raw = json.dumps(body).encode()
        status, verdict = await ASGIClient(server).post("/hook", raw, sign(raw))
        counters = server.metrics.snapshot()["counters"]
    finally:
        server.close()
    return status, verdict, counters


# -- the file text reader -------------------------------------------------


def test_a_text_file_is_one_part_whole():
    assert file_text(KEY_LINE.encode()).parts == [("", KEY_LINE)]


def test_a_utf16_file_with_a_byte_order_mark_is_text():
    assert file_text(KEY_LINE.encode("utf-16")).parts == [("", KEY_LINE)]


def test_a_binary_file_gives_its_printable_runs():
    raw = b"\x00\x01\x02" + KEY_LINE.encode() + b"\xff\x00short\x00"
    assert file_text(raw).parts == [("", KEY_LINE)]


def test_word_s_split_runs_are_joined_again():
    """Word splits one string across runs. Mutation: replace each tag with a
    gap, which leaves the key in two pieces no detector matches."""
    raw = _docx(f"<w:p><w:r><w:t>aws_access_key_id = {FAKE_AWS_KEY[:9]}</w:t></w:r>"
                f"<w:r><w:rPr><w:b/></w:rPr><w:t>{FAKE_AWS_KEY[9:]}</w:t></w:r></w:p>")
    assert KEY_LINE in _texts(raw)


def test_paragraphs_and_cells_end_lines():
    assert xml_text("<w:p><w:t>one</w:t></w:p><w:p><w:t>two</w:t></w:p>") == "one\ntwo"
    assert xml_text('<row><c r="A1"><v>12</v></c><c r="B1"><v>34</v></c></row>') == "12\n34"


def test_entities_are_resolved_and_never_expanded_from_a_dtd():
    """No XML parser runs, so a declared entity is not expanded."""
    xml = ('<!DOCTYPE x [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;">]>'
           "<w:t>&amp;&lt;&b;</w:t>")
    text = xml_text(xml)
    assert "&<" in text and "aaaa" not in text


@pytest.mark.parametrize("xml", [
    "<" * 1_000_000, "<!--" * 250_000, "<![CDATA[" * 100_000, "<w:p " * 200_000,
    "<a " + ' b="' * 250_000, "<w:p>x</w:p>" * 80_000, "\n " * 500_000,
], ids=["lt", "comment", "cdata", "open-tag", "unclosed-quote", "many-tags", "blank-lines"])
def test_hostile_markup_is_read_in_linear_time(xml):
    """Regex alternatives over this markup were quadratic: 200 KB of `<`
    took nine seconds, so a 64 MiB member stalled the scan for hours."""
    import time

    started = time.perf_counter()
    xml_text(xml)
    xml_attributes(xml)
    assert time.perf_counter() - started < 2.0


def test_an_unterminated_tag_s_text_is_still_read():
    assert FAKE_AWS_KEY in xml_text(f"<w:t>ok</w:t><{FAKE_AWS_KEY}")


def test_a_spreadsheet_s_shared_strings_are_read():
    raw = _zip({"xl/sharedStrings.xml": f"<sst><si><t>{KEY_LINE}</t></si></sst>",
                "xl/worksheets/sheet1.xml": "<worksheet/>"})
    assert KEY_LINE in _texts(raw)


def test_a_hyperlink_target_in_an_attribute_is_read():
    target = f"https://admin:{FAKE_AWS_KEY}@db.example.com/"
    rels = (f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            f'<Relationship Id="rId1" Target="{target}" TargetMode="External"/></Relationships>')
    raw = _docx("<w:p/>", **{"word/_rels/document.xml.rels": rels})
    parts = dict(file_text(raw).parts)
    assert target in parts["member[2].attrs"]
    # Schema URIs and short ids are plumbing.
    assert "schemas.openxmlformats" not in parts["member[2].attrs"]
    assert "rId1" not in parts["member[2].attrs"]


def test_attribute_values_keep_their_entities_resolved():
    assert xml_attributes('<a v="x&amp;y-long-value"/>') == 'v="x&y-long-value"'


def test_an_embedded_workbook_is_read():
    inner = _zip({"xl/sharedStrings.xml": f"<sst><si><t>{KEY_LINE}</t></si></sst>"})
    raw = _docx("<w:p/>", **{"word/embeddings/Microsoft_Excel_Worksheet.xlsx": inner})
    text = file_text(raw)
    assert any(where == "member[2].member[0]" and KEY_LINE in part
               for where, part in text.parts)


def test_archives_past_the_depth_limit_are_not_read(monkeypatch):
    monkeypatch.setattr(filecontent, "MAX_DEPTH", 2)
    deepest = _zip({"a.txt": KEY_LINE})
    raw = _zip({"b.zip": _zip({"c.zip": deepest})})
    text = file_text(raw)
    assert KEY_LINE not in "\n".join(p for _, p in text.parts)
    assert "depth_limit" in text.limited


def test_pictures_and_fonts_are_skipped():
    raw = _docx("<w:p/>", **{"word/media/image1.png": b"\x89PNG" + KEY_LINE.encode(),
                             "word/fonts/font1.odttf": KEY_LINE.encode()})
    assert KEY_LINE not in _texts(raw)


def test_a_stored_member_is_read_like_a_deflated_one():
    assert KEY_LINE in _texts(_zip({"a.txt": KEY_LINE}, zipfile.ZIP_STORED))


def test_an_archive_stops_at_the_inflated_limit(monkeypatch):
    """A member that inflates past the limit stops there. Mutation: read
    the member whole, or trust its declared size."""
    monkeypatch.setattr(filecontent, "MAX_INFLATED_BYTES", 64 * 1024)
    monkeypatch.setattr(filecontent, "_CHUNK", 4096)
    raw = _zip({"word/document.xml": "<w:t>" + "A" * (1024 * 1024) + "</w:t>"})
    assert len(raw) < 8192
    text = file_text(raw)
    assert "inflated_limit" in text.limited
    assert sum(len(p) for _, p in text.parts) <= 64 * 1024


def test_an_archive_stops_at_the_member_limit(monkeypatch):
    monkeypatch.setattr(filecontent, "MAX_MEMBERS", 3)
    raw = _zip({f"m{i}.txt": f"member {i} text" for i in range(5)} | {"z.txt": KEY_LINE})
    text = file_text(raw)
    assert "member_limit" in text.limited
    assert len(text.names) == 3 and KEY_LINE not in _texts(raw)


def test_an_encrypted_member_is_reported_not_read():
    raw = bytearray(_zip({"a.txt": KEY_LINE}, zipfile.ZIP_STORED))
    # The general purpose flag's encryption bit, in the local and the
    # central header.
    for sig in (b"PK\x03\x04", b"PK\x01\x02"):
        at = raw.find(sig)
        flag_at = at + (6 if sig == b"PK\x03\x04" else 8)
        raw[flag_at] |= 0x1
    text = file_text(bytes(raw))
    assert "encrypted_member" in text.limited


def test_a_file_that_only_starts_like_a_zip_is_read_as_bytes():
    raw = b"PK\x03\x04" + b"\x00" * 10 + KEY_LINE.encode()
    text = file_text(raw)
    assert "unreadable_archive" in text.limited
    assert KEY_LINE in "\n".join(p for _, p in text.parts)


def test_printable_runs_drop_short_ones():
    assert printable_runs(b"ab\x00abcdefgh\x00") == "abcdefgh"


# -- units -------------------------------------------------------------


def test_a_member_s_name_is_scanned_and_never_written_into_a_locator():
    """Member names are sender data. Mutation: put the name in the locator."""
    name = f"docs/{FAKE_AWS_KEY}.txt"
    units = file_frame_units(file_frame(b64(_zip({name: "hello there"})))).units
    by_locator = {u.locator: u.text for u in units}
    assert by_locator["file.content.member[0]#key"] == name
    assert not any(FAKE_AWS_KEY in u.locator for u in units)


def test_the_labels_media_type_and_size_are_not_scanned():
    body = file_frame(sensitivity_labels={"type": "found", "labels": [
        {"type": "mip", "label_id": "33333333-3333-3333-3333-333333333333",
         "entra_tenant_id": "44444444-4444-4444-4444-444444444444"}]})
    locators = {u.locator for u in file_frame_units(body).units}
    assert locators == {"file.file_name"}


def test_an_unknown_file_field_is_walked():
    body = file_frame(future_field=KEY_LINE)
    units = file_frame_units(body).units
    assert any(u.locator == "file.future_field" and u.text == KEY_LINE for u in units)


def test_file_content_counts_as_content_the_member_did_not_type():
    units = file_frame_units(file_frame(b64(KEY_LINE.encode()))).units
    content = [u for u in units if u.locator == "file.content"]
    assert content and content[0].tool_content


# -- the server --------------------------------------------------------


@pytest.mark.parametrize("raw", [
    KEY_LINE.encode(),
    _docx(f"<w:p><w:r><w:t>{KEY_LINE}</w:t></w:r></w:p>"),
    _zip({"xl/sharedStrings.xml": f"<sst><si><t>{KEY_LINE}</t></si></sst>"}),
], ids=["text", "docx", "xlsx"])
async def test_a_file_holding_a_credential_denies(policy, raw):
    rows: list = []
    status, verdict, counters = await _post(policy, file_frame(b64(raw)), rows)
    assert status == 200 and verdict["action"] == "deny"
    assert counters["file_frames"] == 1
    assert "unknown_frame_type" not in counters
    assert rows[0][0]["event"] == "file"
    assert FAKE_AWS_KEY not in json.dumps(rows[0][0])
    assert FAKE_AWS_KEY not in verdict["deny_reason"]


async def test_a_large_file_s_credential_past_the_base64_run_limit_denies(policy):
    """The scan core decodes base64 runs of at most 8 KiB. Mutation: scan
    `data` as text and leave the decode to it."""
    raw = ("lorem ipsum dolor sit amet " * 4000 + KEY_LINE).encode()
    _, verdict, _ = await _post(policy, file_frame(b64(raw)))
    assert verdict["action"] == "deny"


async def test_a_clean_file_and_random_bytes_allow(policy):
    import random

    for raw in (b"quarterly notes, nothing secret\n",
                random.Random(7).randbytes(200_000),
                _docx("<w:p><w:r><w:t>Quarterly notes</w:t></w:r></w:p>")):
        _, verdict, _ = await _post(policy, file_frame(b64(raw)))
        assert verdict["action"] == "allow", raw[:20]


async def test_a_frame_without_content_scans_its_name_and_allows(policy):
    _, verdict, counters = await _post(policy, file_frame())
    assert verdict["action"] == "allow"
    assert counters["file_content_not_sent"] == 1


async def test_a_credential_in_the_file_name_denies(policy):
    _, verdict, _ = await _post(policy, file_frame(file_name=f"{FAKE_AWS_KEY}.txt"))
    assert verdict["action"] == "deny"


async def test_content_that_does_not_decode_is_unscanned_and_allows_by_default(policy):
    rows: list = []
    _, verdict, counters = await _post(
        policy, file_frame({"type": "base64", "data": "not base64 !!"}), rows)
    assert verdict["action"] == "allow"
    assert counters["file_content_undecodable"] == 1
    assert UNSCANNED_FILE in rows[0][0]["tiers_dropped"]


async def test_a_file_read_in_part_denies_under_on_tier_dropped_deny(tmp_path, monkeypatch):
    """Mutation: leave `unscanned:file` out of `_UNREAD_PARTS`."""
    monkeypatch.setattr(filecontent, "MAX_MEMBERS", 1)
    policy = make_policy(
        detectors={"gitleaks": {"enabled": False, "severity": "block"}},
        server={"mode": "enforce", "secrets": [WHSEC], "on_tier_dropped": "deny",
                "csv_path": str(tmp_path / "t.csv"), "archive_dir": str(tmp_path / "a")})
    raw = _zip({"a.txt": "hello there", "b.txt": "more text here"})
    _, verdict, counters = await _post(policy, file_frame(b64(raw)))
    assert verdict["action"] == "deny"
    assert "part of the file could not be read" in verdict["deny_reason"]
    assert counters["file_content_limited"] == 1


# -- review cases ------------------------------------------------------


async def test_a_large_clean_file_is_read_whole_and_allowed(policy):
    """Text past the unit size limit was `unscanned:oversize`, which denies
    whenever a detector is at block, so every large CSV was denied.
    Mutation: add a part as one unit."""
    row = "2026-12-01,widget,42,ok,quarterly totals for the region\n"
    raw = (row * (7 * 1024 * 1024 // len(row))).encode()
    rows: list = []
    _, verdict, _ = await _post(policy, file_frame(b64(raw)), rows)
    assert verdict["action"] == "allow"
    assert not rows[0][0].get("tiers_dropped")


async def test_a_credential_across_a_chunk_cut_is_found(policy):
    from forgd_verdict.extract import FILE_CHUNK_CHARS, FILE_CHUNK_OVERLAP

    head = "x" * (FILE_CHUNK_CHARS - FILE_CHUNK_OVERLAP - 10)
    raw = (head + "\n" + KEY_LINE + "\n" + "y" * FILE_CHUNK_CHARS).encode()
    _, verdict, _ = await _post(policy, file_frame(b64(raw)))
    assert verdict["action"] == "deny"


def test_utf16_text_in_a_binary_is_read():
    """Word 97 stores a .doc's text as UTF-16LE."""
    raw = b"\xd0\xcf\x11\xe0" + b"\x00" * 64 + KEY_LINE.encode("utf-16-le") + b"\x00\x00\xff"
    assert KEY_LINE in _texts(raw)


def test_a_utf16_xml_member_without_a_byte_order_mark_is_read():
    xml = f'<?xml version="1.0" encoding="UTF-16"?><w:p><w:t>{KEY_LINE}</w:t></w:p>'
    assert KEY_LINE in _texts(_zip({"word/document.xml": xml.encode("utf-16-le")}))


def test_an_xml_member_in_a_declared_encoding_joins_its_runs():
    xml = (f'<?xml version="1.0" encoding="windows-1252"?><w:p><w:t>caf\xe9 '
           f"{KEY_LINE[:-6]}</w:t><w:t>{KEY_LINE[-6:]}</w:t></w:p>").encode("cp1252")
    assert KEY_LINE in _texts(_zip({"word/document.xml": xml}))


def test_a_zip_after_other_bytes_is_read():
    stub = b"#!/bin/sh\necho installing\nexit 0\n"
    text = _texts(stub + _zip({"payload/config.txt": KEY_LINE}))
    assert KEY_LINE in text and "echo installing" in text


def test_a_gzip_stream_is_read():
    import gzip

    assert KEY_LINE in _texts(gzip.compress(KEY_LINE.encode()))


def test_text_in_an_xml_comment_is_read():
    xml = f'<?xml version="1.0"?><config><!-- old: {KEY_LINE} --><a/></config>'
    assert KEY_LINE in _texts(_zip({"app/config.xml": xml}))


def test_a_text_member_that_starts_like_markup_is_read_whole():
    """Only a member named as XML, or one with an XML declaration, has its
    markup removed. Mutation: treat any member starting `<` as XML."""
    readme = f"<!-- generated -->\n# Setup\n<{FAKE_AWS_KEY}>\n"
    assert FAKE_AWS_KEY in _texts(_zip({"README.md": readme}))


def test_an_attribute_keeps_its_name():
    assert xml_attributes('<conn password="hunter2-but-longer"/>') == \
        'password="hunter2-but-longer"'


def test_reading_stops_at_the_time_limit(monkeypatch):
    monkeypatch.setattr(filecontent, "MAX_SECONDS", -1.0)
    text = file_text(_zip({"a.txt": KEY_LINE}))
    assert "time_limit" in text.limited and not text.parts


def test_reading_stops_at_the_text_limit(monkeypatch):
    monkeypatch.setattr(filecontent, "MAX_TEXT_CHARS", 100)
    text = file_text(_zip({"a.txt": "a" * 80, "b.txt": "b" * 80, "c.txt": "c" * 80}))
    assert "text_limit" in text.limited
    assert sum(len(p) for _, p in text.parts) == 100


def test_numeric_references_past_the_limit_are_left_and_reported(monkeypatch):
    monkeypatch.setattr(filecontent, "MAX_NUMERIC_REFS", 3)
    limited: set[str] = set()
    assert xml_text("<t>&#65;&#66;</t>", limited) == "AB" and not limited
    assert xml_text("<t>&#65;&#66;&#67;&#68;</t>", limited) == "&#65;&#66;&#67;&#68;"
    assert limited == {"entity_limit"}


@pytest.mark.parametrize("unit", ["ab&lt;p&gt;", "&lt;p&gt;x\n", "<w:r><w:t>x</w:t></w:r>"])
def test_a_small_archive_of_dense_markup_stays_within_time_and_memory(unit):
    """A 90 KB .docx inflating to 60 MiB of markup took ten seconds and
    held 1.9 GB. Scaled to 16 MiB here."""
    import time
    import tracemalloc

    raw = _zip({"word/document.xml": unit * (16 * 1024 * 1024 // len(unit))})
    tracemalloc.start()
    started = time.perf_counter()
    file_text(raw)
    elapsed = time.perf_counter() - started
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert elapsed < filecontent.MAX_SECONDS + 1.5
    assert peak < 200 * 1024 * 1024
