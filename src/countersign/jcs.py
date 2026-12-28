"""RFC 8785 JSON Canonicalization Scheme (JCS) for Countersign v2.

Handles CPython float formatting pitfalls (ADR-004):
- Rejects NaN, +Infinity, -Infinity
- Normalizes -0.0 -> 0 and integral floats -> integer notation
- Formats numbers using ECMAScript ES6 Number.prototype.toString() rules
- Sorts object keys by UTF-16 code units (RFC 8785 Section 3.2.3)
"""

from __future__ import annotations

import json
import math
from typing import Any


def _format_es6_float(value: float) -> str:
    """Format a finite IEEE-754 float per ECMAScript / RFC 8785 Section 3.2.2.3."""
    if math.isnan(value) or math.isinf(value):
        raise ValueError(f"Non-finite float not allowed in JCS: {value!r}")
    if value == 0.0:
        return "0"
    if value < 0.0:
        return "-" + _format_es6_float(-value)

    # Python's repr(float) produces the shortest round-trip decimal representation.
    text = repr(value).lower()
    if "e" in text:
        mantissa, exp_str = text.split("e", 1)
        exp = int(exp_str)
    else:
        mantissa = text
        exp = 0

    if "." in mantissa:
        int_part, frac_part = mantissa.split(".", 1)
        digits = (int_part + frac_part).lstrip("0")
        exp += len(int_part) - 1 if int_part != "0" else -(len(frac_part) - len(frac_part.lstrip("0")) + 1)
    else:
        digits = mantissa.lstrip("0")
        exp += len(digits) - 1

    digits = digits.rstrip("0")
    if not digits:
        return "0"

    k = len(digits)
    n = exp + 1  # value = 0.<digits> * 10^n

    if k <= n <= 21:
        return digits + ("0" * (n - k))
    if 0 < n <= 21:
        return digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return "0." + ("0" * (-n)) + digits

    exp_out = n - 1
    sign = "+" if exp_out >= 0 else "-"
    if k == 1:
        return f"{digits}e{sign}{abs(exp_out)}"
    return f"{digits[0]}.{digits[1:]}e{sign}{abs(exp_out)}"


def _serialize(obj: Any) -> str:
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, int):
        return str(obj)
    if isinstance(obj, float):
        return _format_es6_float(obj)
    if isinstance(obj, str):
        return json.dumps(obj, ensure_ascii=False)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(_serialize(item) for item in obj) + "]"
    if isinstance(obj, dict):
        items: list[tuple[str, Any]] = []
        for k, v in obj.items():
            if not isinstance(k, str):
                raise TypeError(f"JCS object keys must be strings, got {type(k).__name__}")
            items.append((k, v))
        # RFC 8785 Section 3.2.3: sort property names by UTF-16 code units
        items.sort(key=lambda kv: kv[0].encode("utf-16-be"))
        return "{" + ",".join(f"{json.dumps(k, ensure_ascii=False)}:{_serialize(v)}" for k, v in items) + "}"
    raise TypeError(f"Unsupported type for JCS canonicalization: {type(obj).__name__}")


def jcs_str(obj: Any) -> str:
    """Return RFC 8785 canonical JSON string."""
    return _serialize(obj)


def jcs_bytes(obj: Any) -> bytes:
    """Return RFC 8785 canonical UTF-8 JSON bytes."""
    return _serialize(obj).encode("utf-8")
