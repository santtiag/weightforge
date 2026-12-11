"""RFC 8785 (JSON Canonicalization Scheme - JCS) and DSSE v1 PAE helpers."""

from __future__ import annotations

import json
import math
from typing import Any


def _escape_string(value: str) -> str:
    out = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x0C:
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _format_number(value: int | float) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if not math.isfinite(value):
        raise ValueError("Non-finite floats are forbidden in RFC 8785 JCS")
    if value == 0.0:
        return "0"
    rendered = json.dumps(value)
    if rendered.endswith(".0"):
        return rendered[:-2]
    return rendered


def canonical_jcs_str(value: Any) -> str:
    """Serializes a JSON-compatible Python object into RFC 8785 JCS canonical JSON."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _format_number(value)
    if isinstance(value, str):
        return _escape_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_jcs_str(item) for item in value) + "]"
    if isinstance(value, dict):
        # RFC 8785 Section 3.2.3: sort property names by UTF-16 code units.
        items = sorted(value.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        parts = [f"{_escape_string(k)}:{canonical_jcs_str(v)}" for k, v in items]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"Unsupported type for JCS canonicalization: {type(value)!r}")


def canonical_jcs_bytes(value: Any) -> bytes:
    """Serializes a value into UTF-8 RFC 8785 JCS canonical bytes."""
    return canonical_jcs_str(value).encode("utf-8")


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Computes DSSE v1 Pre-Authentication Encoding (PAE)."""
    pt_bytes = payload_type.encode("utf-8")
    header = f"DSSEv1 {len(pt_bytes)} {payload_type} {len(payload)} ".encode("utf-8")
    return header + payload
