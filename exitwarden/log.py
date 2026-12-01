"""Logging, built on the standard library's logging module, so that every error can be traced.

  * Records go to stderr, which systemd passes to the journal, and to a rotating file,
    /var/log/exitwarden/exitwarden.log (2 MB a file, three rotated files kept). For the services
    the journal is the complete record. The file is best effort: the panel, the subscription
    timer and the command line write it from separate processes, RotatingFileHandler takes no
    lock between them, and a record can occasionally be lost.
  * The log directory is created with mode 0700 and the file is set to 0600. When the file cannot
    be opened (not root, CI, a read-only filesystem), records go to stderr only: logging never
    keeps the program from starting, the same choice store.state_lock makes without its lock file.
  * Each panel request is bound to a request ID of 8 hex digits (a contextvar). An unhandled
    exception is logged under that ID and the ID is returned to the panel, so that
    `grep <ID> /var/log/exitwarden/exitwarden.log` finds the traceback.
  * Credentials are redacted from every record before it is written (see redact): share links
    of every kind lose their userinfo and, for vmess and the base64 form of ss, their encoded
    body; a URL loses its userinfo, path and query, where subscription and webhook addresses
    carry their tokens; and known secret fields (password, uuid, secret, token, authorization)
    lose their values. The expressions cover the usual spellings, and what really keeps
    credentials out of the log is that callers log node names and ids, never a node dict.
  * Until setup_logging is called the "exitwarden" logger is silent: importing this module gives
    it a NullHandler and sets propagate to False, so a program that only imports the package
    (the regression suite, for instance) gets nothing on stderr.
"""

from __future__ import annotations

import contextvars
import logging
import os
import re
import secrets
from logging.handlers import RotatingFileHandler

DEFAULT_LOG_DIR = os.environ.get("EXITWARDEN_LOG_DIR", "/var/log/exitwarden")
DEFAULT_LOG_FILE = os.path.join(DEFAULT_LOG_DIR, "exitwarden.log")

# Request ID of the current context: "-" outside a panel request (the subscription timer, the
# command line); the panel binds one per request in Handler._safe.
_reqid: contextvars.ContextVar[str] = contextvars.ContextVar("exitwarden_reqid", default="-")

# Until setup_logging runs, records are discarded instead of reaching stderr, so that importing
# the package (as the regression suite does) prints nothing.
_logger = logging.getLogger("exitwarden")
_logger.addHandler(logging.NullHandler())
_logger.propagate = False

# What redact removes, in this order. Each puts ****** in place of what it removes.
#   1) In an http, https, ws, wss or ftp URL: the userinfo, and the path, query and fragment,
#      where subscription and webhook addresses carry their tokens. The authority (up to the first
#      /, ? or #) is split at its last @, as urllib does, so a password containing @ is handled;
#      the host and port stay, also in a URL that has a query and no path.
#   2) In a share link: the userinfo before the last @ (password, UUID, method:password), or the
#      whole body up to the # of the node name when there is no @, which covers vmess (a base64
#      JSON object with the UUID) and the base64 form of ss. The host, port, query and name stay.
#   3) An Authorization header, to the end of the line: the key may be quoted (a dict repr, JSON)
#      and the value has several words (Bearer or Token, then the credential).
#   4) A bearer token on its own.
#   5) A credential key with one value: password, uuid, secret, token, access_token, api_key and
#      the like, as key=value or key: value.
#   6) A quoted value after such a key and a space, as in `password 'xxx'`. Unquoted prose is
#      left alone, so that ordinary sentences are not damaged.
_SECRET_KEYS = ("password|obfs[-_]?password|uuid|secret|token|"
                "access_token|api_token|auth_token|csrf_token|refresh_token|id_token|"
                "api_key|secret_key|private_key|access_key")
_MASK = "******"
# A URL: scheme, authority, and the rest up to whitespace or a quote.
_URL_RE = re.compile(r"(?i)\b((?:https?|wss?|ftp)://)([^\s/?#\"'<>]*)([^\s\"'<>]*)")
# The share links of the protocols exitwarden reads, and of others a subscription may hold.
_SHARE_LINK_RE = re.compile(
    r"(?i)\b(hysteria2|hy2|hysteria|vless|vmess|trojan|ssr|ss|tuic|socks5|socks|anytls|"
    r"wireguard|juicity|mieru)://([^\s\"'<>]*)")
# Punctuation that ends a sentence or a parenthesis right after a URL or link; it stays as it is.
_TRAILING = ").,;:"


def _split_trailing(token: str) -> tuple[str, str]:
    """`token` without the punctuation at its end that belongs to the text around it, and that
    punctuation. A ) stays in the token when the token has a ( of its own."""
    end = len(token)
    while end and token[end - 1] in _TRAILING:
        if token[end - 1] == ")" and "(" in token[:end - 1]:
            break
        end -= 1
    return token[:end], token[end:]


def _redact_url(m) -> str:
    authority = m.group(2).rsplit("@", 1)[-1]
    rest, tail = _split_trailing(m.group(3))
    if rest not in ("", "/"):
        rest = rest[0] + _MASK
    return m.group(1) + authority + rest + tail


def _redact_share_link(m) -> str:
    body, tail = _split_trailing(m.group(2))
    head, sep, name = body.partition("#")
    at = head.rfind("@")
    if at >= 0:
        head = _MASK + head[at:]
    elif head:
        head = _MASK
    return f"{m.group(1)}://{head}{sep}{name}{tail}"


_AUTHZ_RE = re.compile(r"(?i)(\bauthorization\b\s*['\"]?\s*[:=]\s*).*")   # .* stays on one line
_BEARER_RE = re.compile(r"(?i)(\bbearer\s+)\S+")
_SECRET_KV_RE = re.compile(
    r"(?i)\b(" + _SECRET_KEYS + r")\b\s*['\"]?\s*[:=]\s*(\"[^\"]*\"|'[^']*'|\S+)")
_SECRET_QUOTED_RE = re.compile(
    r"(?i)\b(" + _SECRET_KEYS + r")\b\s+(\"[^\"]*\"|'[^']*')")


def redact(text: str) -> str:
    """`text` with the credentials it may hold replaced by ******: those of URLs, share links,
    Authorization headers, bearer tokens and credential keys (see the list above). Every log record
    passes through it, and so do messages that reach the journal or a webhook by another way."""
    text = _URL_RE.sub(_redact_url, text)
    text = _SHARE_LINK_RE.sub(_redact_share_link, text)
    text = _AUTHZ_RE.sub(r"\1" + _MASK, text)
    text = _BEARER_RE.sub(r"\1" + _MASK, text)
    text = _SECRET_KV_RE.sub(lambda m: f"{m.group(1)}={_MASK}", text)
    return _SECRET_QUOTED_RE.sub(lambda m: f"{m.group(1)} {_MASK}", text)


class _ScrubFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


class _ReqIdFilter(logging.Filter):
    """Puts the current request ID on every record, where the format reads it as %(reqid)s."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.reqid = _reqid.get()
        return True


_CONFIGURED = False
_log_file: str | None = None      # the log file that was opened; None: stderr only, no file to read


def current_log_file() -> str | None:
    """Path of the log file setup_logging opened, or None (not set up, or stderr only)."""
    return _log_file


def setup_logging(level: str = "INFO", file_path: str | None = None) -> logging.Logger:
    """Configure the "exitwarden" logger; a second call changes nothing. file_path defaults to
    DEFAULT_LOG_FILE, and when it cannot be opened records go to stderr only."""
    global _CONFIGURED, _log_file
    if _CONFIGURED:
        return _logger
    _CONFIGURED = True
    _logger.setLevel(getattr(logging, str(level).upper(), logging.INFO))
    fmt = _ScrubFormatter(
        "%(asctime)s %(levelname)s [exitwarden] [%(reqid)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    rid = _ReqIdFilter()
    # stderr, always attached; under systemd it reaches the journal
    sh = logging.StreamHandler()
    sh.setFormatter(fmt)
    sh.addFilter(rid)
    _logger.addHandler(sh)
    # the rotating file, best effort: without it (not root, CI, read-only) stderr is what remains
    path = file_path or DEFAULT_LOG_FILE
    try:
        os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
        fh = RotatingFileHandler(path, maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        fh.setFormatter(fmt)
        fh.addFilter(rid)
        _logger.addHandler(fh)
        _log_file = path                  # the file in use, for read_logs and the self-test
    except OSError:
        # Not raised: a log file that cannot be opened must not stop the program. Records still
        # reach stderr, and with it the journal; _log_file stays None.
        _logger.warning("Cannot write the log file %s, logging to stderr only", path)
    return _logger


def get_logger(name: str = "") -> logging.Logger:
    return logging.getLogger("exitwarden" + (f".{name}" if name else ""))


def new_request_id() -> str:
    return secrets.token_hex(4)


def bind_request_id(rid: str | None = None) -> str:
    """Bind a request ID to the current context and return it. The panel calls this once per
    request, in Handler._safe."""
    rid = rid or new_request_id()
    _reqid.set(rid)
    return rid


def get_request_id() -> str:
    return _reqid.get()


def read_logs(lines: int = 200, level: str = "", grep: str = "") -> list:
    """Lines of the log file, filtered, for `exitwarden logs`, /api/syslogs and the self-test.

    `level` and `grep` are substring filters on the formatted line: `level` matches the level
    name between spaces (" WARNING "), `grep` ignores case. The last `lines` lines that pass are
    returned, or all of them when `lines` is 0. When the file cannot be read the result is one
    line that says so; nothing is raised, because looking at the log must not fail in turn."""
    path = _log_file or DEFAULT_LOG_FILE
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            buf = f.readlines()
    except OSError as e:
        return [f"Cannot read the log file {path}: {e}\n"]
    if level:
        token = f" {level.upper()} "
        buf = [ln for ln in buf if token in ln]
    if grep:
        gl = grep.lower()
        buf = [ln for ln in buf if gl in ln.lower()]
    return buf[-lines:] if lines else buf
