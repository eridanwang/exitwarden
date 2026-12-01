"""What a panel request sends: its JSON body, and the fields of the body with the types they must
have.

The endpoints of the api_* modules take their input through these functions. A body that is not a
JSON object, a field of the wrong type, a missing field and a value out of range raise Refused,
which the panel's server answers with 400 (or the status the refusal names) and the message; a
malformed request never ends in a 500.
"""

from __future__ import annotations

import json
import re

MAX_BODY = 4 * 1024 * 1024        # bytes; a larger body is refused, so that it cannot fill memory


class Refused(ValueError):
    """A request that cannot be served as it is. The message is for the user."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def parse_body(raw: bytes) -> dict:
    """A request body as a JSON object; an empty body is an empty object."""
    if not raw.strip():
        return {}
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise Refused("The request body is not valid JSON") from None
    if not isinstance(value, dict):
        raise Refused("The request body must be a JSON object")
    return value


def _kind(value) -> str:
    """The JSON type of a value, for messages."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true or false"
    if isinstance(value, (int, float)):
        return "a number"
    if isinstance(value, str):
        return "a string"
    if isinstance(value, list):
        return "a list"
    return "an object"


def text(body: dict, key: str, *, required: bool = False, default: str = "", label: str = "") -> str:
    """The string `body[key]`; `default` when it is absent, unless it is required."""
    label = label or key
    if key not in body:
        if required:
            raise Refused(f"{label} is missing")
        return default
    value = body[key]
    if not isinstance(value, str):
        raise Refused(f"{label} must be a string, not {_kind(value)}")
    return value


def flag(body: dict, key: str, default: bool = False, *, label: str = "") -> bool:
    """The boolean `body[key]`; `default` when it is absent."""
    if key not in body:
        return default
    value = body[key]
    if not isinstance(value, bool):
        raise Refused(f"{label or key} must be true or false, not {_kind(value)}")
    return value


def number(body: dict, key: str, low: int, high: int, *, default=None, label: str = "") -> int:
    """The whole number `body[key]` in low..high; `default` when it is absent, and missing when
    there is no default. A string of digits counts as the number it spells."""
    label = label or key
    if key not in body:
        if default is None:
            raise Refused(f"{label} is missing")
        return default
    value = body[key]
    if isinstance(value, str) and re.fullmatch(r"\s*\d{1,18}\s*", value):
        value = int(value)
    elif isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise Refused(f"{label} must be a whole number from {low} to {high}")
    return value


def mapping(body: dict, key: str, *, required: bool = False, label: str = ""):
    """The object `body[key]`; None when it is absent and not required."""
    label = label or key
    if key not in body:
        if required:
            raise Refused(f"{label} is missing")
        return None
    value = body[key]
    if not isinstance(value, dict):
        raise Refused(f"{label} must be an object, not {_kind(value)}")
    return value


def sequence(body: dict, key: str, *, required: bool = False, label: str = ""):
    """The list `body[key]`; None when it is absent and not required."""
    label = label or key
    if key not in body:
        if required:
            raise Refused(f"{label} is missing")
        return None
    value = body[key]
    if not isinstance(value, list):
        raise Refused(f"{label} must be a list, not {_kind(value)}")
    return value


def choice(body: dict, key: str, choices, default: str, *, label: str = "") -> str:
    """The string `body[key]`, which must be one of `choices`; `default` when it is absent."""
    value = text(body, key, default=default, label=label)
    if value not in choices:
        raise Refused(f"{label or key} must be one of {', '.join(choices)}")
    return value
