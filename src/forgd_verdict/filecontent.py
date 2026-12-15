"""The text of a file an inference-hook file frame carries.

A file frame's `file.content.data` is the whole file in base64. The scan
core reads text, so this turns the file into text parts:

* A file that decodes as text (UTF-8, or UTF-16 with a byte order mark)
  is one part, whole.
* A gzip stream is inflated and its content read as below.
* A zip archive, which is what an Office Open XML file (.docx, .xlsx,
  .pptx) is, is read member by member, whether or not other bytes come
  before it. An XML member gives two parts: its character data with the
  markup removed, so text that Word splits across runs is joined again,
  with the text of its comments; and its attributes as `name="value"`
  lines, where a hyperlink target or a document property sits. A member
  that is an archive, such as a workbook embedded in a document, is read
  the same way down to MAX_DEPTH. A text member is one part, whole, and
  any other member gives its runs of printable text. Images and fonts are
  skipped.
* Anything else gives its runs of printable text, ASCII and UTF-16, as
  `strings` and `strings -el` print them.

The file is untrusted input built by whoever uploaded it. Nothing here
parses XML, so no entity is expanded, and every pass over markup is a
regex that cannot backtrack past the next `<` or a `str.find`, so each is
linear. Every read is bounded: MAX_MEMBERS members, MAX_INFLATED_BYTES
inflated in all, read in chunks so a member that claims a small size and
inflates to more stops at the limit, MAX_TEXT_CHARS of text kept, and
MAX_SECONDS of work. Whatever a limit leaves unread is named in
`FileText.limited`, never raised.

Text compressed inside other formats, such as a PDF's streams, is not
extracted.
"""

from __future__ import annotations

import binascii
import codecs
import contextlib
import io
import re
import time
import zipfile
import zlib
from dataclasses import dataclass, field

# The most members read from one file's archives, nested ones included.
MAX_MEMBERS = 2_000
# The most bytes inflated from one file's archives and gzip streams.
MAX_INFLATED_BYTES = 64 * 1024 * 1024
# The most characters of text kept from one file, over every part.
MAX_TEXT_CHARS = 32 * 1024 * 1024
# The most time spent reading one file. Checked between members and
# between the passes over one member.
MAX_SECONDS = 3.0
# A file is depth 1. An archive or gzip stream inside it is read at depth
# 2 and 3; deeper is not.
MAX_DEPTH = 3
# Numeric character references decoded in one member. Each is a Python
# call, so a member of nothing else costs seconds; past this many the
# member's references are left as written and the file is reported read
# in part.
MAX_NUMERIC_REFS = 200_000
_CHUNK = 1024 * 1024
# Markup is read in windows of about this many characters, each cut just
# before a `<`, so no tag or entity is split and each pass over a window
# makes a bounded number of matches. One pass over a whole member of
# `ab<p>` repeated made millions and held over a gigabyte.
_WINDOW = 1024 * 1024

ZIP_MAGIC = b"PK\x03\x04"
GZIP_MAGIC = b"\x1f\x8b"
_UTF16_BOMS = (b"\xff\xfe", b"\xfe\xff")

# Members never read: pictures, media and fonts, which hold no text a
# detector looks for and whose bytes give printable runs that are noise.
_SKIP_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".emf", ".wmf",
    ".svgz", ".ico", ".webp", ".heic", ".mp3", ".mp4", ".m4a", ".wav", ".avi",
    ".mov", ".wmv", ".ttf", ".otf", ".odttf", ".woff", ".woff2", ".fntdata",
)
_XML_SUFFIXES = (".xml", ".rels", ".vml", ".xhtml", ".svg")
_ZIP_SUFFIXES = (".zip", ".docx", ".docm", ".dotx", ".xlsx", ".xlsm", ".xltx",
                 ".pptx", ".pptm", ".potx", ".odt", ".ods", ".odp", ".jar")

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0e-\x1f\x7f]")
_XML_DECL = re.compile(rb"<\?xml\b[^<>]{0,200}?encoding\s*=\s*[\"']([A-Za-z0-9_.:-]{1,40})")

# Markup. None of these can run past the next `<`, so a failed match costs
# at most the distance to it.
#
# A comment and a CDATA section can hold `<`, so they are matched only up to
# the last closer in the text, where every opener has a closer after it and
# a lazy match never rescans.
_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_CDATA = re.compile(r"<!\[CDATA\[(.*?)\]\]>", re.S)
_DECL = re.compile(r"<[?!][^<>]*>")
# The end of an element whose content reads as its own line or cell: a
# paragraph, a table cell or row, a spreadsheet cell or shared string, a
# line break or a tab. Every other tag is removed without a gap, so
# `<w:t>AB</w:t><w:t>CD</w:t>` reads `ABCD`.
_BREAK_TAG = re.compile(
    r"</?(?:[A-Za-z_][\w.-]*:)?(?:p|br|tab|tc|tr|td|th|row|c|si|is|cr|li|div|h[1-6])"
    r"(?:[\s/][^<>]*)?>", re.I)
_TAG = re.compile(r"<[^<>]*>")
_ATTR_TAG = re.compile(r"<[A-Za-z_][^<>]*>")
# A name starts only where no name character is before it, so a long run of
# name characters is not retried from each of its positions.
_ATTR = re.compile(r"""(?<![\w:.-])([A-Za-z_][\w:.-]*+)\s*=\s*(?:"([^"<]*)"|'([^'<]*)')""")
_NUMERIC_REF = re.compile(r"&#(?:[xX]([0-9A-Fa-f]{1,6})|([0-9]{1,7}));")
# Attribute values that are schema plumbing rather than content.
_SCHEMA_URI = re.compile(r"https?://(?:schemas\.(?:openxmlformats|microsoft)\.(?:org|com)"
                         r"|purl\.org|www\.w3\.org|schemas\.android\.com)/")
# The shortest attribute value kept: shorter ones are ids and flags.
MIN_ATTR_CHARS = 9

# The shortest run of printable text kept from bytes that are not text.
MIN_RUN_CHARS = 8
_PRINTABLE_RUN = re.compile(rb"[\t\n\r\x20-\x7e]{%d,}" % MIN_RUN_CHARS)
_UTF16LE_RUN = re.compile(rb"(?:[\t\n\r\x20-\x7e]\x00){%d,}" % MIN_RUN_CHARS)


class _OutOfTime(Exception):
    pass


@dataclass
class FileText:
    """A file's text. `parts` is (where, text) in file order: `where` is
    "" for the file itself, or `member[i]` (and `member[i].attrs`) for the
    i-th member of an archive, nested members as `member[i].member[j]` and
    a gzip stream's content as `.gz`. `names` is (where, member name) for
    each member read. `limited` names each reason something was left
    unread."""

    parts: list[tuple[str, str]] = field(default_factory=list)
    names: list[tuple[str, str]] = field(default_factory=list)
    limited: set[str] = field(default_factory=set)


@dataclass
class _Reader:
    out: FileText
    deadline: float
    inflated_left: int
    members_left: int
    text_left: int

    def check_time(self) -> None:
        if time.monotonic() > self.deadline:
            self.out.limited.add("time_limit")
            raise _OutOfTime

    def part(self, where: str, text: str) -> None:
        if not text:
            return
        if len(text) > self.text_left:
            self.out.limited.add("text_limit")
            text = text[:self.text_left]
        self.text_left -= len(text)
        if text:
            self.out.parts.append((where, text))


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
    `raw`, read as single bytes and as UTF-16LE, one per line."""
    runs = [m.group(0).decode("ascii") for m in _PRINTABLE_RUN.finditer(raw)]
    runs.extend(m.group(0).decode("utf-16-le") for m in _UTF16LE_RUN.finditer(raw))
    return "\n".join(runs)


def _closed(pattern: re.Pattern, closer: str, text: str, repl) -> str:
    """`pattern` replaced in `text` up to the last `closer`, where each
    opener has a closer after it. The rest is left as it is."""
    last = text.rfind(closer)
    if last < 0:
        return text
    cut = last + len(closer)
    return pattern.sub(repl, text[:cut]) + text[cut:]


def _escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _numeric(m: re.Match) -> str:
    try:
        return chr(int(m.group(1), 16) if m.group(1) else int(m.group(2)))
    except (ValueError, OverflowError):
        return m.group(0)


def unescape(text: str, limited: set[str] | None = None) -> str:
    """The predefined XML entities, `&nbsp;` and numeric character
    references resolved, `&amp;` last so `&amp;lt;` reads `&lt;`. Past
    MAX_NUMERIC_REFS numeric references they are left as written and
    "entity_limit" added to `limited`."""
    if "&" not in text:
        return text
    text = (text.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"')
            .replace("&apos;", "'").replace("&nbsp;", " "))
    if "&#" in text:
        if text.count("&#") <= MAX_NUMERIC_REFS:
            text = _NUMERIC_REF.sub(_numeric, text)
        elif limited is not None:
            limited.add("entity_limit")
    return text.replace("&amp;", "&")


_BLANK_LINES = re.compile(r"\n(?:[^\S\n]*\n)+")


def _windows(xml: str):
    """`xml` in pieces of about _WINDOW characters, each but the first
    starting at a `<`."""
    pos, n = 0, len(xml)
    while pos < n:
        end = pos + _WINDOW
        if end >= n:
            yield xml[pos:]
            return
        cut = xml.rfind("<", pos + 1, end)
        if cut < 0:
            cut = end
        yield xml[pos:cut]
        pos = cut


def _window_text(xml: str, limited: set[str] | None) -> str:
    xml = _closed(_COMMENT, "-->", xml, lambda m: "\n" + _escape(m.group(1)) + "\n")
    xml = _closed(_CDATA, "]]>", xml, lambda m: _escape(m.group(1)))
    xml = _DECL.sub("", xml)
    xml = _BREAK_TAG.sub("\n", xml)
    xml = _TAG.sub("", xml)
    return _BLANK_LINES.sub("\n", unescape(xml, limited))


def _window_attributes(xml: str, limited: set[str] | None) -> str:
    lines = []
    for tag in _ATTR_TAG.finditer(xml):
        for m in _ATTR.finditer(tag.group(0)):
            value = m.group(2) if m.group(2) is not None else m.group(3)
            if len(value) >= MIN_ATTR_CHARS and not _SCHEMA_URI.match(value):
                lines.append(f'{m.group(1)}="{value}"')
    return unescape("\n".join(lines), limited) + "\n" if lines else ""


def _by_window(read, xml: str, limited: set[str] | None, check, room: int | None) -> str:
    out: list[str] = []
    kept = 0
    for window in _windows(xml):
        if check is not None:
            check()
        piece = read(window, limited)
        out.append(piece)
        kept += len(piece)
        if room is not None and kept >= room:
            if limited is not None:
                limited.add("text_limit")
            break
    return "".join(out).strip()


def xml_text(xml: str, limited: set[str] | None = None, check=None,
             room: int | None = None) -> str:
    """The character data of an XML or HTML document and the text of its
    comments, markup removed and entities resolved. A paragraph, cell,
    row, break or comment ends a line. `check` is called before each
    window; reading stops once `room` characters are kept."""
    return _by_window(_window_text, xml, limited, check, room)


def xml_attributes(xml: str, limited: set[str] | None = None, check=None,
                   room: int | None = None) -> str:
    """Each attribute of an XML document whose value has at least
    MIN_ATTR_CHARS characters and is not a schema URI, as `name="value"`,
    one per line, entities resolved."""
    return _by_window(_window_attributes, xml, limited, check, room)


def file_text(raw: bytes) -> FileText:
    """The text parts of the file `raw`."""
    reader = _Reader(FileText(), time.monotonic() + MAX_SECONDS,
                     MAX_INFLATED_BYTES, MAX_MEMBERS, MAX_TEXT_CHARS)
    with contextlib.suppress(_OutOfTime):
        _read(raw, "", "", 1, reader)
    return reader.out


def _is_zip(data: bytes, lower: str) -> bool:
    if data.startswith(ZIP_MAGIC) or lower.endswith(_ZIP_SUFFIXES):
        return True
    try:
        return zipfile.is_zipfile(io.BytesIO(data))
    except (OSError, ValueError):  # pragma: no cover - defensive
        return False


def _read(data: bytes, where: str, lower: str, depth: int, reader: _Reader) -> None:
    """Add the parts of `data` at `where` to the reader's output."""
    reader.check_time()
    if data.startswith(GZIP_MAGIC):
        if depth >= MAX_DEPTH:
            reader.out.limited.add("depth_limit")
        else:
            inflated = _gunzip(data, reader)
            if inflated is not None:
                _read(inflated, f"{where}.gz" if where else "gz", "", depth + 1, reader)
                return
    if _is_zip(data, lower):
        if depth >= MAX_DEPTH:
            reader.out.limited.add("depth_limit")
        elif _read_zip(data, where, depth, reader):
            if not data.startswith(ZIP_MAGIC):
                # Bytes before the archive, such as a script stub.
                reader.part(where, printable_runs(data))
            return
        elif data.startswith(ZIP_MAGIC):
            reader.out.limited.add("unreadable_archive")
    _bytes_parts(data, where, lower, depth, reader)


def _bytes_parts(data: bytes, where: str, lower: str, depth: int, reader: _Reader) -> None:
    """A member or a file that is not an archive."""
    xml = _xml_member(data, lower) if depth > 1 else None
    if xml is not None:
        reader.part(where, xml_text(xml, reader.out.limited, reader.check_time,
                                    reader.text_left))
        reader.part(f"{where}.attrs", xml_attributes(xml, reader.out.limited,
                                                     reader.check_time, reader.text_left))
        return
    text = as_text(data)
    reader.part(where, text if text is not None else printable_runs(data))


def _xml_member(data: bytes, lower: str) -> str | None:
    """An archive member's text, when it is XML: a member named as XML, or
    one that starts with an XML declaration, decoded as UTF-8 or UTF-16
    with a byte order mark, as UTF-16 without one when it starts `<`, or in
    the encoding its declaration names."""
    head = data[:4]
    if head.startswith(b"<\x00"):
        text = data.decode("utf-16-le", "replace")
    elif head.startswith(b"\x00<"):
        text = data.decode("utf-16-be", "replace")
    else:
        text = as_text(data)
        if text is None:
            m = _XML_DECL.match(data[:512].lstrip(b" \t\r\n"))
            if m is None:
                return None
            try:
                text = data.decode(codecs.lookup(m.group(1).decode("ascii")).name, "replace")
            except LookupError:
                return None
    if lower.endswith(_XML_SUFFIXES) or text.lstrip("﻿ \t\r\n").startswith("<?xml"):
        return text
    return None


def _gunzip(data: bytes, reader: _Reader) -> bytes | None:
    """A gzip stream's content, at most what is left of the inflated
    budget, or None when it does not inflate."""
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    buf = bytearray()
    try:
        pending = data
        while pending:
            room = reader.inflated_left
            if room <= 0:
                reader.out.limited.add("inflated_limit")
                break
            chunk = inflater.decompress(pending, min(_CHUNK, room))
            buf += chunk
            reader.inflated_left -= len(chunk)
            pending = inflater.unconsumed_tail
            if inflater.eof or not chunk:
                break
    except zlib.error:
        if not buf:
            return None
        reader.out.limited.add("unreadable_member")
    return bytes(buf)


def _read_zip(raw: bytes, where: str, depth: int, reader: _Reader) -> bool:
    """Add the parts of the archive `raw`. False when it is not an archive
    this can open, in which case nothing was added."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(raw))
        members = archive.infolist()
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, ValueError,
            NotImplementedError, EOFError):
        return False
    out = reader.out
    with archive:
        for i, info in enumerate(members):
            reader.check_time()
            if reader.members_left <= 0:
                out.limited.add("member_limit")
                break
            if reader.inflated_left <= 0:
                out.limited.add("inflated_limit")
                break
            if info.is_dir():
                continue
            reader.members_left -= 1
            here = f"{where}.member[{i}]" if where else f"member[{i}]"
            name = info.filename
            out.names.append((here, name))
            lower = name.lower()
            if lower.endswith(_SKIP_SUFFIXES):
                continue
            if info.flag_bits & 0x1:
                out.limited.add("encrypted_member")
                continue
            data = _inflate(archive, info, reader)
            if data is not None:
                _read(data, here, lower, depth + 1, reader)
    return True


def _inflate(archive: zipfile.ZipFile, info: zipfile.ZipInfo, reader: _Reader) -> bytes | None:
    """The member's bytes, at most what is left of the inflated budget.
    A member cut at the limit is returned as far as it was read."""
    buf = bytearray()
    try:
        with archive.open(info) as member:
            while True:
                room = reader.inflated_left
                if room <= 0:
                    reader.out.limited.add("inflated_limit")
                    break
                chunk = member.read(min(_CHUNK, room))
                if not chunk:
                    break
                buf += chunk
                reader.inflated_left -= len(chunk)
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError,
            EOFError, RuntimeError):
        # A damaged member, an unsupported compression method, or a CRC
        # that fails at the end: keep what was read.
        reader.out.limited.add("unreadable_member")
        if not buf:
            return None
    return bytes(buf)
