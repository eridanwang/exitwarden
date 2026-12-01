"""The YAML writer for mihomo's config.yaml.

No PyYAML: a minimal YAML serializer is built in. Strings are written with JSON escaping (a JSON
string is a valid YAML double-quoted scalar), so characters such as / and + in a password are
safe.
"""

from __future__ import annotations

import json
import re


def _yaml_scalar(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if v is None:
        return "null"
    if isinstance(v, (int, float)):
        return str(v)
    return _yaml_quote(str(v))


# Characters json.dumps leaves as they are but a YAML reader rejects (DEL, C1 controls, U+FFFE,
# U+FFFF), reads as a line break (NEL, LS, PS) or as a byte-order mark. They are written as escapes.
_YAML_UNSAFE_RE = re.compile("[\x7f-\x9f  ﻿￾￿]")
_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def _yaml_quote(s: str) -> str:
    """A string as a YAML double-quoted scalar. A JSON string is one, once the characters above
    are escaped; a lone surrogate cannot be encoded as UTF-8 and becomes U+FFFD."""
    out = json.dumps(_SURROGATE_RE.sub("�", s), ensure_ascii=False)
    return _YAML_UNSAFE_RE.sub(lambda m: "\\u%04x" % ord(m.group()), out)


_SAFE_KEY_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.\-]*")
_YAML_WORDS = {"true", "false", "yes", "no", "on", "off", "null", "y", "n"}


def _yaml_key(k) -> str:
    """A dict key as it is written to YAML: an ordinary key bare, an unsafe one (with ':', '#' or
    whitespace, or empty) quoted and escaped. Keys such as those of plugin-opts come from
    untrusted subscriptions and may hold special characters, which would otherwise make the YAML
    invalid or inject into it.
    A key is written bare only when a YAML reader takes it as a plain string: it starts with a
    letter and is not a boolean or null word."""
    k = str(k)
    if _SAFE_KEY_RE.fullmatch(k) and k.lower() not in _YAML_WORDS:
        return k
    return _yaml_quote(k)


def to_yaml(data, indent: int = 0) -> str:
    pad = "  " * indent
    lines: list[str] = []
    if isinstance(data, dict):
        for k, v in data.items():
            key = _yaml_key(k)
            if isinstance(v, dict) and v:
                lines.append(f"{pad}{key}:")
                lines.append(to_yaml(v, indent + 1))
            elif isinstance(v, list) and v:
                lines.append(f"{pad}{key}:")
                lines.append(to_yaml(v, indent + 1))
            elif isinstance(v, (dict, list)):  # empty container; _yaml_scalar would quote it
                lines.append(f"{pad}{key}: {'{}' if isinstance(v, dict) else '[]'}")
            else:
                lines.append(f"{pad}{key}: {_yaml_scalar(v)}")
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and item:
                # A dict in a list: its first key follows '- ' and the others align with it.
                inner = to_yaml(item, indent + 1)
                inner_lines = inner.split("\n")
                first = inner_lines[0][len(pad) + 2:]
                lines.append(f"{pad}- {first}")
                lines.extend(inner_lines[1:])
            elif isinstance(item, list) and item:
                lines.append(f"{pad}-")
                lines.append(to_yaml(item, indent + 1))
            elif isinstance(item, (dict, list)):  # empty container; _yaml_scalar would quote it
                lines.append(f"{pad}- {'{}' if isinstance(item, dict) else '[]'}")
            else:
                lines.append(f"{pad}- {_yaml_scalar(item)}")
    return "\n".join(lines)
