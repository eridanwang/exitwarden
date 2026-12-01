"""Lenient conversions of values from a stored state, a form or a subscription: a value of the
wrong type or form gives a default instead of an error, so that one bad field does not break
everything else.
"""

from __future__ import annotations

import math
import re


def safe_int(v, default: int) -> int:
    """Lenient conversion to int: "443" and "1.0" convert; None and text that is not a number give
    the default, so that one bad field does not break generation of the whole config. 'inf' and
    '1e400' (float() accepts them, but int() would raise OverflowError) and nan give the default
    as well."""
    try:
        f = float(v)
    except (TypeError, ValueError, OverflowError):
        return default
    return int(f) if math.isfinite(f) else default


def bandwidth(value, default: str) -> str:
    """The bandwidth string when it contains a digit, otherwise the default: a value without a
    number, such as ' Mbps', must not be passed on to mihomo."""
    s = str(value or "").strip()
    return s if re.search(r"\d", s) else default
