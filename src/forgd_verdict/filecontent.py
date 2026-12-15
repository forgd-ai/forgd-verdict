"""The text of a file an inference-hook file frame carries.

A file frame's `file.content.data` is the whole file in base64. The scan
core reads text, so this turns the file into text parts:

* A file that decodes as text (UTF-8, or UTF-16 with a byte order mark)
  is one part, whole.
* A zip archive, which is what an Office Open XML file (.docx, .xlsx,
  .pptx) is, is read member by member. An XML member gives two parts: its
  character data with the markup removed, so text that Word splits across
  runs is joined again, and its attribute values, where a hyperlink target
  or a document property sits. A zip member, such as a workbook embedded
  in a document, is read the same way down to MAX_ZIP_DEPTH. Any other
  member gives its runs of printable text, as `strings` prints them.
  Images and fonts are skipped.
* Anything else gives its runs of printable text.

The archive is untrusted input built by whoever uploaded it. Nothing here
parses XML (an entity expansion cannot happen in a regex), and every read
is bounded: at most MAX_MEMBERS members, MAX_INFLATED_BYTES inflated bytes
in all, read in chunks so a member that claims a small size and inflates
to more stops at the limit. Whatever a limit leaves unread is reported in
`FileText.limited`, never raised.

Text compressed inside other formats, such as a PDF's streams, is not
extracted.
"""

from __future__ import annotations

import binascii
import html
import io
import re
import zipfile
from dataclasses import dataclass, field

# The most members read from one archive, nested archives included.
MAX_MEMBERS = 2_000
# The most bytes inflated from one file's archives, nested ones included.
MAX_INFLATED_BYTES = 64 * 1024 * 1024
# A zip inside a zip is read; one inside that is read; deeper is not.
MAX_ZIP_DEPTH = 3
_CHUNK = 1024 * 1024

ZIP_MAGIC = b"PK\x03\x04"
_UTF16_BOMS = (b"\xff\xfe", b"\xfe\xff")

# Members never read: pictures, media and fonts, which hold no text a
# detector looks for and whose bytes give printable runs that are noise.
_SKIP_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".emf", ".wmf",
    ".svgz", ".ico", ".webp", ".heic", ".mp3", ".mp4", ".m4a", ".wav", ".avi",
    ".mov", ".wmv", ".ttf", ".otf", ".odttf", ".woff", ".woff2", ".fntdata",
)
_XML_SUFFIXES = (".xml", ".rels", ".vml", ".svg", ".xhtml", ".html", ".htm")
_ZIP_SUFFIXES = (".zip", ".docx", ".docm", ".dotx", ".xlsx", ".xlsm", ".xltx",
                 ".pptx", ".pptm", ".potx", ".odt", ".ods", ".odp", ".jar")

# The local names of elements that end a line or a cell: a paragraph, a
# table cell or row, a spreadsheet cell or shared string, a line break or a
# tab. Every other tag is removed without a gap, so
# `<w:t>AB</w:t><w:t>CD</w:t>` reads `ABCD`.
_BREAK_NAMES = frozenset({"p", "br", "tab", "tc", "tr", "td", "th", "row", "c", "si",
                          "is", "cr", "li", "div", "h1", "h2", "h3", "h4", "h5", "h6"})
# Attribute values that are schema plumbing rather than content.
_SCHEMA_URI = re.compile(r"https?://(?:schemas\.(?:openxmlformats|microsoft)\.(?:org|com)"
                         r"|purl\.org|www\.w3\.org|schemas\.android\.com)/")
# The shortest attribute value kept: shorter ones are ids and flags.
MIN_ATTR_CHARS = 9

# The shortest run of printable text kept from bytes that are not text.
MIN_RUN_CHARS = 8
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0e-\x1f\x7f]")
_PRINTABLE_RUN = re.compile(rb"[\t\n\r\x20-\x7e]{%d,}" % MIN_RUN_CHARS)


@dataclass
class FileText:
    """A file's text. `parts` is (where, text) in file order: `where` is
    "" for the file itself, or `member[i]` (and `member[i].attrs`) for the
    i-th member of the archive, nested members as `member[i].member[j]`.
    `names` is (where, member name) for each member read. `limited`
    names each reason something was left unread."""

    parts: list[tuple[str, str]] = field(default_factory=list)
    names: list[tuple[str, str]] = field(default_factory=list)
    limited: set[str] = field(default_factory=set)


def decode_base64(data: str) -> bytes | None:
    """`data`, RFC 4648 base64 with or without line breaks, as bytes, or
    None when it does not decode."""
    try:
        return binascii.a2b_base64(data.encode("ascii", "strict"))
    except (binascii.Error, UnicodeEncodeError, ValueError):
        return None


def as_text(raw: bytes) -> str | None:
    """`raw` decoded, when it is text: UTF-16 with a byte order mark, or
    UTF-8 holding no control characters but tab, CR, LF and form feed."""
    if raw.startswith(_UTF16_BOMS):
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError:
            return None
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None
    if _CONTROL.search(text):
        return None
    return text


def printable_runs(raw: bytes) -> str:
    """The runs of at least MIN_RUN_CHARS printable ASCII characters in
    `raw`, one per line."""
    return "\n".join(m.group(0).decode("ascii") for m in _PRINTABLE_RUN.finditer(raw))


def _markup(xml: str):
    """Walk `xml` once: yield ("text", s) for character data, with a CDATA
    section's text escaped so unescaping restores it, and ("tag", s) for
    the inside of each tag. Comments, processing instructions and
    declarations yield nothing. A `<` with no `>` after it is text.

    Every step is a `str.find` from where the last one stopped, so the walk
    is linear in the length of `xml`; regex alternatives over attacker
    markup were quadratic (200 KB of `<` took nine seconds)."""
    pos, n = 0, len(xml)
    while pos < n:
        i = xml.find("<", pos)
        if i < 0:
            yield "text", xml[pos:]
            return
        if i > pos:
            yield "text", xml[pos:i]
        if xml.startswith("<!--", i):
            j = xml.find("-->", i + 4)
            pos = n if j < 0 else j + 3
        elif xml.startswith("<![CDATA[", i):
            j = xml.find("]]>", i + 9)
            yield "text", html.escape(xml[i + 9:n if j < 0 else j], quote=False)
            pos = n if j < 0 else j + 3
        elif xml.startswith(("<?", "<!"), i):
            j = xml.find(">", i + 2)
            pos = n if j < 0 else j + 1
        else:
            j = xml.find(">", i + 1)
            if j < 0:
                yield "text", xml[i:]
                return
            yield "tag", xml[i + 1:j]
            pos = j + 1


def _local_name(tag: str) -> str:
    parts = tag.strip().lstrip("/").split(None, 1)
    return parts[0].rstrip("/").rsplit(":", 1)[-1].lower() if parts else ""


def _drop_blank_lines(text: str) -> str:
    return "\n".join(line for line in text.split("\n") if line.strip())


def xml_text(xml: str) -> str:
    """The character data of an XML or HTML document, markup removed and
    entities resolved. A paragraph, cell, row or break ends a line."""
    out = []
    for kind, piece in _markup(xml):
        if kind == "text":
            out.append(piece)
        elif _local_name(piece) in _BREAK_NAMES:
            out.append("\n")
    return _drop_blank_lines(html.unescape("".join(out))).strip()


def _attribute_values(tag: str):
    """Each quoted value after an `=` in the inside of one tag, in one
    pass. An unclosed quote runs to the end of the tag."""
    pos, n = 0, len(tag)
    while True:
        k = tag.find("=", pos)
        if k < 0:
            return
        m = k + 1
        while m < n and tag[m] in " \t\r\n":
            m += 1
        if m >= n or tag[m] not in "\"'":
            pos = m
            continue
        e = tag.find(tag[m], m + 1)
        yield tag[m + 1:n if e < 0 else e]
        if e < 0:
            return
        pos = e + 1


def xml_attributes(xml: str) -> str:
    """The attribute values of an XML document of at least MIN_ATTR_CHARS
    characters that are not schema URIs, one per line, entities resolved."""
    values = []
    for kind, piece in _markup(xml):
        if kind != "tag":
            continue
        for value in _attribute_values(piece):
            if len(value) >= MIN_ATTR_CHARS and not _SCHEMA_URI.match(value):
                values.append(html.unescape(value))
    return "\n".join(values)


def file_text(raw: bytes) -> FileText:
    """The text parts of the file `raw`."""
    out = FileText()
    if raw.startswith(ZIP_MAGIC):
        budget = [MAX_INFLATED_BYTES, MAX_MEMBERS]
        if _read_zip(raw, "", 1, budget, out):
            return out
        # Not a zip after all, or one this cannot open: read as bytes.
        out.limited.add("unreadable_archive")
    text = as_text(raw)
    if text is not None:
        out.parts.append(("", text))
    else:
        runs = printable_runs(raw)
        if runs:
            out.parts.append(("", runs))
    return out


def _read_zip(raw: bytes, where: str, depth: int, budget: list[int],
              out: FileText) -> bool:
    """Add the parts of the archive `raw` to `out`. False when it is not
    an archive this can open, in which case nothing was added."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(raw))
        members = archive.infolist()
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, ValueError,
            NotImplementedError, EOFError):
        return False
    with archive:
        for i, info in enumerate(members):
            if budget[1] <= 0:
                out.limited.add("member_limit")
                break
            if budget[0] <= 0:
                out.limited.add("inflated_limit")
                break
            if info.is_dir():
                continue
            budget[1] -= 1
            here = f"{where}.member[{i}]" if where else f"member[{i}]"
            name = info.filename
            out.names.append((here, name))
            lower = name.lower()
            if lower.endswith(_SKIP_SUFFIXES):
                continue
            if info.flag_bits & 0x1:
                out.limited.add("encrypted_member")
                continue
            data = _inflate(archive, info, budget, out)
            if data is None:
                continue
            if data.startswith(ZIP_MAGIC) or lower.endswith(_ZIP_SUFFIXES):
                if depth >= MAX_ZIP_DEPTH:
                    out.limited.add("depth_limit")
                    continue
                if _read_zip(data, here, depth + 1, budget, out):
                    continue
            _member_parts(data, lower, here, out)
    return True


def _inflate(archive: zipfile.ZipFile, info: zipfile.ZipInfo, budget: list[int],
             out: FileText) -> bytes | None:
    """The member's bytes, at most what is left of the inflated budget.
    A member cut at the limit is returned as far as it was read."""
    buf = bytearray()
    try:
        with archive.open(info) as member:
            while True:
                room = budget[0]
                if room <= 0:
                    out.limited.add("inflated_limit")
                    break
                chunk = member.read(min(_CHUNK, room))
                if not chunk:
                    break
                buf += chunk
                budget[0] -= len(chunk)
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError,
            EOFError, RuntimeError):
        # A damaged member, an unsupported compression method, or a CRC
        # that fails at the end: keep what was read.
        out.limited.add("unreadable_member")
        if not buf:
            return None
    return bytes(buf)


def _member_parts(data: bytes, lower: str, here: str, out: FileText) -> None:
    text = as_text(data)
    if text is not None and (lower.endswith(_XML_SUFFIXES) or text.lstrip().startswith("<")):
        body = xml_text(text)
        if body:
            out.parts.append((here, body))
        attrs = xml_attributes(text)
        if attrs:
            out.parts.append((f"{here}.attrs", attrs))
        return
    if text is not None:
        if text:
            out.parts.append((here, text))
        return
    runs = printable_runs(data)
    if runs:
        out.parts.append((here, runs))
