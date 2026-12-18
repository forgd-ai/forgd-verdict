"""OTLP log and trace exports, as JSON and as protobuf, built by hand for
the collector tests.

The protobuf encoder is test-only. Writing it out longhand is the point: it
is an independent implementation of the wire format, so a decoder bug has to
be made twice to pass.
"""

from __future__ import annotations

import json


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        out.append(byte | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _tag(field_no: int, wire: int) -> bytes:
    return _varint(field_no << 3 | wire)


def _len_field(field_no: int, payload: bytes) -> bytes:
    return _tag(field_no, 2) + _varint(len(payload)) + payload


def _str_field(field_no: int, text: str) -> bytes:
    return _len_field(field_no, text.encode("utf-8"))


def _any_string(text: str) -> bytes:
    return _str_field(1, text)


def _kv(key: str, value: str) -> bytes:
    return _str_field(1, key) + _len_field(2, _any_string(value))


def _attrs(field_no: int, pairs: dict[str, str]) -> bytes:
    return b"".join(_len_field(field_no, _kv(k, v)) for k, v in pairs.items())


def logs_protobuf(records: list[dict], resource: dict[str, str]) -> bytes:
    log_records = b"".join(
        _len_field(2, _attrs(6, r["attributes"]) + _len_field(5, _any_string(r["body"])))
        for r in records
    )
    scope_logs = _len_field(2, log_records)
    resource_msg = _len_field(1, _attrs(1, resource))
    return _len_field(1, resource_msg + scope_logs)


def _json_attrs(pairs: dict[str, str]) -> list[dict]:
    return [{"key": k, "value": {"stringValue": v}} for k, v in pairs.items()]


def logs_json(records: list[dict], resource: dict[str, str]) -> bytes:
    return json.dumps(
        {
            "resourceLogs": [
                {
                    "resource": {"attributes": _json_attrs(resource)},
                    "scopeLogs": [
                        {
                            "logRecords": [
                                {
                                    "attributes": _json_attrs(r["attributes"]),
                                    "body": {"stringValue": r["body"]},
                                }
                                for r in records
                            ]
                        }
                    ],
                }
            ]
        }
    ).encode()


def traces_json(spans: list[dict], resource: dict[str, str]) -> bytes:
    return json.dumps(
        {
            "resourceSpans": [
                {
                    "resource": {"attributes": _json_attrs(resource)},
                    "scopeSpans": [
                        {
                            "spans": [
                                {
                                    "name": s["name"],
                                    "attributes": _json_attrs(s["attributes"]),
                                    "events": [
                                        {
                                            "name": e["name"],
                                            "attributes": _json_attrs(e["attributes"]),
                                        }
                                        for e in s.get("events", [])
                                    ],
                                }
                                for s in spans
                            ]
                        }
                    ],
                }
            ]
        }
    ).encode()


RESOURCE = {"service.name": "claude-code", "organization.id": "org-abc"}


def _log_batch(n, tail_text=None):
    import json as _json

    recs = [{"body": {"stringValue": f"benign {i}"},
             "attributes": [{"key": "event.name",
                             "value": {"stringValue": "user.message"}}]}
            for i in range(n)]
    if tail_text:
        recs.append({"body": {"stringValue": tail_text},
                     "attributes": [{"key": "event.name",
                                     "value": {"stringValue": "user.message"}}]})
    return _json.dumps({"resourceLogs": [
        {"resource": {"attributes": []},
         "scopeLogs": [{"logRecords": recs}]}]}).encode()


_AMP_LEAF = "\\" * 300


def _json_nested(depth: int, leaf: str) -> dict:
    value: dict = {"stringValue": leaf}
    for _ in range(depth):
        value = {"arrayValue": {"values": [value]}}
    return value


def _pb_nested(depth: int, leaf: str) -> bytes:
    value = _any_string(leaf)
    for _ in range(depth):
        value = _len_field(5, _len_field(1, value))
    return value


def amplified_logs(encoding: str, records: int, attrs: int) -> bytes:
    """`records` log records of `attrs` attributes, each an array nested to
    MAX_DEPTH around a short run of backslashes."""
    from forgd_verdict.otel.payload import MAX_DEPTH

    if encoding == "json":
        value = _json_nested(MAX_DEPTH, _AMP_LEAF)
        recs = [{"attributes": [{"key": f"a{k}", "value": value} for k in range(attrs)]}
                for _ in range(records)]
        return json.dumps({"resourceLogs": [{"scopeLogs": [{"logRecords": recs}]}]}).encode()
    kv = b"".join(_len_field(6, _str_field(1, f"a{k}") + _len_field(2, _pb_nested(MAX_DEPTH, _AMP_LEAF)))
                  for k in range(attrs))
    recs = b"".join(_len_field(2, kv) for _ in range(records))
    return _len_field(1, _len_field(2, recs))
