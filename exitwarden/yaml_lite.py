"""A minimal YAML reader without dependencies, for the proxies list of a Clash/mihomo subscription.

It supports the subset such files need:
  * block mappings (key: value, or key: followed by an indented structure)
  * block sequences (- item, - key: value)
  * flow collections {a: b, c: [d, e]} and [a, b]
  * single- and double-quoted scalars, booleans, null, integers, floats, UTF-8 node names
  * block scalars | and > (best effort, so that a subscription holding certificates or other
    multi-line content can still be read)
  * anchors &name, aliases *name and the merge key <<: (common in aggregated configs)
  * several documents separated by ---: only the first is read, so that the keys of a later
    one cannot replace its keys and lose nodes
It does not aim to cover the YAML specification. When a text cannot be read, load() raises
YamlError; the caller reports that, and nothing else is affected.
"""

from __future__ import annotations

import re


class YamlError(ValueError):
    pass


# The header of a block scalar: | or >, with an optional chomping or indentation indicator
# (|-, >+, |2) and nothing after it.
_BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?\d*$")


def _strip_comment(line: str) -> str:
    """Remove a # comment from a line; a # inside quotes does not start one."""
    out, q, i = [], None, 0
    while i < len(line):
        c = line[i]
        if q:
            out.append(c)
            if c == "\\" and q == '"' and i + 1 < len(line):
                out.append(line[i + 1]); i += 2; continue
            if c == q:
                q = None
        elif c in ('"', "'"):
            q = c; out.append(c)
        elif c == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        else:
            out.append(c)
        i += 1
    return "".join(out).rstrip()


_SIMPLE_ESCAPES = {"0": "\0", "a": "\a", "b": "\b", "t": "\t", "\t": "\t", "n": "\n", "v": "\v", "f": "\f",
                   "r": "\r", "e": "\x1b", " ": " ", '"': '"', "/": "/", "\\": "\\",
                   "N": "\x85", "_": "\xa0", "L": " ", "P": " "}
_HEX_ESCAPES = {"x": 2, "u": 4, "U": 8}


def _unescape(s: str) -> str:
    """Decode the escape sequences of a YAML double-quoted scalar. A UTF-16 surrogate pair written
    as two \\u escapes becomes one character; an escape that is not valid is kept as written."""
    out, i, n = [], 0, len(s)
    while i < n:
        c = s[i]
        if c != "\\" or i + 1 >= n:
            out.append(c)
            i += 1
            continue
        e = s[i + 1]
        width = _HEX_ESCAPES.get(e)
        digits = s[i + 2:i + 2 + width] if width else ""
        if e in _SIMPLE_ESCAPES:
            out.append(_SIMPLE_ESCAPES[e])
            i += 2
        elif width and len(digits) == width and all(d in "0123456789abcdefABCDEF" for d in digits):
            code = int(digits, 16)
            i += 2 + width
            if 0xD800 <= code <= 0xDBFF and s[i:i + 2] == "\\u":
                low = s[i + 2:i + 6]
                if len(low) == 4 and all(d in "0123456789abcdefABCDEF" for d in low) \
                        and 0xDC00 <= int(low, 16) <= 0xDFFF:
                    code = 0x10000 + ((code - 0xD800) << 10) + (int(low, 16) - 0xDC00)
                    i += 6
            out.append(chr(code) if code <= 0x10FFFF and not 0xD800 <= code <= 0xDFFF else "�")
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _unquote(v: str) -> str:
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        s = v[1:-1]
        return _unescape(s) if v[0] == '"' else s.replace("''", "'")
    return v


class _Int(int):
    """An integer scalar that remembers how it was written, so that a value meant as text
    (`password: 0123456`) converts back to exactly that text with str()."""

    def __new__(cls, text: str):
        obj = super().__new__(cls, int(text))
        obj.raw = text
        return obj

    def __str__(self) -> str:
        return self.raw


class _Float(float):
    """A float scalar that remembers how it was written (`short-id: 12e4`); see _Int."""

    def __new__(cls, text: str):
        obj = super().__new__(cls, float(text))
        obj.raw = text
        return obj

    def __str__(self) -> str:
        return self.raw


def _scalar(v: str):
    v = v.strip()
    if v == "" or v == "~" or v.lower() == "null":
        return None
    if v[0] in "[{":
        try:
            val, rest = _parse_flow(v)
            if not rest.strip():
                return val
        except YamlError:
            pass
        # Not a valid flow collection (a password, node name or certificate fragment that happens
        # to start with [ or {): it is taken as a plain string. Raising here would fail the whole
        # document, and every node of the subscription would be lost over one field.
        return v
    if v[0] in ("'", '"'):
        return _unquote(v)
    low = v.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    try:
        return _Int(v)
    except ValueError:
        pass
    try:
        return _Float(v)
    except ValueError:
        pass
    return v


# ---------------------------------------------------------------- flow collections {} and []
def _parse_flow(s: str):
    s = s.lstrip()
    if s[0] == "[":
        return _parse_flow_seq(s)
    if s[0] == "{":
        return _parse_flow_map(s)
    raise YamlError("Not the start of a flow collection")


def _read_flow_token(s: str) -> tuple[str, str]:
    """Read up to the next top-level comma or closing bracket. Returns (token, rest), where rest
    starts at that delimiter."""
    depth, q, i = 0, None, 0
    while i < len(s):
        c = s[i]
        if q:
            if c == "\\" and q == '"' and i + 1 < len(s):
                i += 2; continue
            if c == q:
                q = None
        elif c in ('"', "'"):
            q = c
        elif c in "[{":
            depth += 1
        elif c in "]}":
            if depth == 0:
                break
            depth -= 1
        elif c == "," and depth == 0:
            break
        i += 1
    return s[:i], s[i:]


def _parse_flow_seq(s: str):
    s = s[1:]  # skip [
    items = []
    while True:
        s = s.lstrip()
        if s.startswith("]"):
            return items, s[1:]
        if not s:
            raise YamlError("The flow sequence is not closed")
        tok, s = _read_flow_token(s)
        items.append(_scalar(tok.strip()))
        s = s.lstrip()
        if s.startswith(","):
            s = s[1:]
        elif s.startswith("]"):
            return items, s[1:]


def _parse_flow_map(s: str):
    s = s[1:]  # skip {
    d = {}
    while True:
        s = s.lstrip()
        if s.startswith("}"):
            return d, s[1:]
        if not s:
            raise YamlError("The flow mapping is not closed")
        tok, s = _read_flow_token(s)
        key, _, val = tok.partition(":")
        d[_unquote(key.strip())] = _scalar(val.strip())
        s = s.lstrip()
        if s.startswith(","):
            s = s[1:]
        elif s.startswith("}"):
            return d, s[1:]


# ---------------------------------------------------------------- block structures
def _split_kv(text: str) -> tuple[str, str | None]:
    """Split `key: value` into (key, value or None). The colon must be outside quotes."""
    q, i = None, 0
    while i < len(text):
        c = text[i]
        if q:
            if c == q:
                q = None
        elif c in ('"', "'"):
            q = c
        elif c == ":" and (i + 1 == len(text) or text[i + 1] in " \t"):
            return text[:i].strip(), text[i + 1:].strip()
        i += 1
    return text.strip(), None


class _Reader:
    def __init__(self, text: str):
        self.lines = []
        self.full: list[str] = []     # parallel to self.lines, with indentation: for block scalars
        for raw in text.splitlines():
            # Only tabs in the leading indentation become spaces (four each). A tab further in (a
            # real tab inside a quoted header or password, say) is data and stays as it is.
            body = raw.lstrip(" \t")
            lead = raw[:len(raw) - len(body)].replace("\t", "    ")
            s = _strip_comment(lead + body)
            stripped = s.strip()
            if stripped in ("---", "..."):
                if self.lines:        # a later document: only the first one is read
                    break
                continue
            if not stripped:
                continue
            indent = len(s) - len(s.lstrip(" "))
            self.lines.append((indent, stripped))
            self.full.append(s)
        self.i = 0
        self.anchors: dict[str, object] = {}

    def parse(self):
        if not self.lines:
            return None
        # A first line that opens a flow collection ({...} or [...]) is read as the document;
        # anything else is block structure.
        if self.lines[0][1][:1] in "[{":
            return _scalar(self.lines[0][1])
        return self._block(self.lines[0][0])

    def _block(self, indent: int):
        ind, text = self.lines[self.i]
        if text.startswith("- ") or text == "-":
            return self._seq(indent)
        return self._map(indent)

    # Merge key <<: the aliased mapping is merged into the current dict, which keeps its own keys.
    def _assign(self, d: dict, key: str, value):
        if key == "<<":
            merges = value if isinstance(value, list) else [value]
            for m in merges:
                # In `<<: [*a, *b]` (a flow list of aliases, common in aggregated configs) the
                # aliases arrive as the strings '*a' and '*b': the flow parser knows no anchors.
                # They are resolved here, or every key to be merged would be dropped silently.
                if isinstance(m, str) and m.startswith("*"):
                    m = self.anchors.get(m[1:].strip())
                if isinstance(m, dict):
                    for k, v in m.items():
                        d.setdefault(k, v)
            return
        d[key] = value

    # A value in scalar position: an &anchor definition, an *alias reference or a plain scalar.
    def _resolve_scalar(self, val: str):
        val = val.strip()
        if val.startswith("&"):
            name, _, rest = val[1:].partition(" ")
            v = _scalar(rest) if rest.strip() else None
            self.anchors[name] = v
            return v
        if val.startswith("*"):
            return self.anchors.get(val[1:].strip())
        return _scalar(val)

    def _block_scalar(self, indent: int, indicator: str = "|") -> str:
        """Collect the following lines indented deeper than `indent` as a block scalar (best
        effort). `indicator` is |, >, |-, >+ and so on: > folds line breaks into spaces, | keeps
        them, '-' strips trailing ones. The lines come from self.full and are shifted left by the
        block's smallest indentation, which keeps the relative indentation of PEM and the like."""
        rows = []
        while self.i < len(self.lines) and self.lines[self.i][0] > indent:
            rows.append(self.full[self.i])
            self.i += 1
        if not rows:
            return ""
        base = min(len(r) - len(r.lstrip(" ")) for r in rows)
        parts = [r[base:] for r in rows]
        sep = " " if indicator.startswith(">") else "\n"
        text = sep.join(parts)
        if indicator.endswith("-"):     # chomping '-' (strip): no trailing line breaks
            text = text.rstrip("\n")
        return text

    def _map(self, indent: int):
        d = {}
        while self.i < len(self.lines):
            ind, text = self.lines[self.i]
            if ind < indent:
                break
            if ind > indent:
                raise YamlError(f"Unexpected indentation at {text!r}")
            key, val = _split_kv(text)
            key = _unquote(key)
            self._consume_value(d, key, val, indent)
        return d

    def _child_block_indent(self, col: int):
        """With the key's line consumed and self.i on the next line, decide whether that line
        starts the key's block value.

        Returns the indentation column to descend into, or None (no child block: the value is
        null). A child block has one of two forms:
          1) a mapping or sequence indented deeper than the key (indent > col);
          2) a block sequence in the key's own column. The `- ` marker counts as indentation,
             so YAML allows `proxies:\\n- a\\n- b` (PyYAML's default output, and the format of
             most subscription providers).
        """
        if self.i >= len(self.lines):
            return None
        nind, ntext = self.lines[self.i]
        if nind > col:
            return nind
        if nind == col and (ntext.startswith("- ") or ntext == "-"):
            return nind
        return None

    def _consume_value(self, container: dict, key: str, val: str | None, col: int):
        """Store the value of `key: val` in container[key], whether it is empty, a block, a block
        scalar, an anchor or an alias. On entry self.i is on the key's line; on return it is on
        the next line to process."""
        if val is None or val == "":
            self.i += 1
            cind = self._child_block_indent(col)
            if cind is not None:
                self._assign(container, key, self._block(cind))
            else:
                self._assign(container, key, None)
        elif _BLOCK_SCALAR_RE.match(val):
            self.i += 1
            self._assign(container, key, self._block_scalar(col, val))
        elif val.startswith("&") and len(val.split()) == 1:
            # an anchor on a block: &name followed by an indented child block
            name = val[1:]
            self.i += 1
            cind = self._child_block_indent(col)
            block = self._block(cind) if cind is not None else None
            self.anchors[name] = block
            self._assign(container, key, block)
        else:
            self._assign(container, key, self._resolve_scalar(val))
            self.i += 1

    def _seq(self, indent: int):
        items = []
        while self.i < len(self.lines):
            ind, text = self.lines[self.i]
            if ind < indent or not (text.startswith("- ") or text == "-"):
                break
            if ind > indent:
                raise YamlError(f"Unexpected indentation in a sequence at {text!r}")
            rest = text[1:].strip()
            if rest == "":                          # '-' followed by an indented block
                self.i += 1
                if self.i < len(self.lines) and self.lines[self.i][0] > indent:
                    items.append(self._block(self.lines[self.i][0]))
                else:
                    items.append(None)
            elif rest[0] in "[{":                   # flow collection
                items.append(_scalar(rest))
                self.i += 1
            elif rest.startswith("&") and len(rest.split()) == 1:
                # `- &anchor` followed by an indented mapping or sequence (aggregated and
                # hand-written configs often anchor a whole proxy). Taken as a plain scalar, the
                # anchor would be None and the indented lines would fail the whole document.
                name = rest[1:]
                self.i += 1
                if self.i < len(self.lines) and self.lines[self.i][0] > indent:
                    block = self._block(self.lines[self.i][0])
                else:
                    block = None
                self.anchors[name] = block
                items.append(block)
            else:
                k, v = _split_kv(rest)
                if v is None:                       # a plain scalar item
                    items.append(self._resolve_scalar(rest))
                    self.i += 1
                else:                               # `- key: value`: a mapping starts on this line
                    item: dict = {}
                    # the key's column is the one after "- "
                    key_col = ind + (len(text) - len(rest))
                    kk0 = _unquote(k)
                    if v == "":
                        # The first key has no value on its line: a deeper child block may follow,
                        # or a block sequence in the key's own column. _child_block_indent decides,
                        # as in _consume_value, so that such a sequence is found (missing it can
                        # fail the whole subscription) and no line is skipped.
                        self.i += 1
                        cind = self._child_block_indent(key_col)
                        self._assign(item, kk0, self._block(cind) if cind is not None else None)
                    elif _BLOCK_SCALAR_RE.match(v):
                        self.i += 1
                        self._assign(item, kk0, self._block_scalar(key_col, v))
                    else:
                        self._assign(item, kk0, self._resolve_scalar(v))
                        self.i += 1
                    # further keys of the same mapping are indented to key_col
                    while self.i < len(self.lines) and self.lines[self.i][0] == key_col \
                            and not self.lines[self.i][1].startswith("- "):
                        kk, vv = _split_kv(self.lines[self.i][1])
                        kk = _unquote(kk)
                        self._consume_value(item, kk, vv, key_col)
                    items.append(item)
        return items


def load(text: str):
    """Parse YAML text into Python objects. Raises YamlError on failure."""
    try:
        return _Reader(text).parse()
    except (IndexError, ValueError, RecursionError) as e:
        raise YamlError(str(e))
