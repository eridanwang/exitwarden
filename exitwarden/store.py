"""Persisted state: nodes, rules, subscriptions and settings, kept in one JSON file.

mihomo's config.yaml is generated entirely from this state, so state.json is the single source of
truth. The panel and the command line, wizard included, both read and write it, then render the
config with config_gen and apply it.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import time

try:
    import fcntl                       # Unix only; without it state_lock does nothing
except ImportError:                    # pragma: no cover
    fcntl = None

from . import config_gen, parser, values
from . import settings as _settings      # settings is the name of locals and a parameter here
from .log import get_logger

_log = get_logger("store")

STATE_DIR = os.environ.get("EXITWARDEN_DIR", "/etc/exitwarden")
STATE_FILE = os.path.join(STATE_DIR, "state.json")
LOCK_FILE = STATE_FILE + ".lock"


@contextlib.contextmanager
def state_lock():
    """Cross-process mutual exclusion for the read-modify-write section on state.json.

    The CLI (the scheduled subscription update, for example) and the panel process rewrite the
    same state.json concurrently, and their atomic writes alone do not prevent lost updates.
    Callers wrap the whole read-modify-write:
        with state_lock():
            store = Store(); ...changes...; store.save()
    When the lock file cannot be opened the section runs unlocked, so that the tool keeps working.
    """
    if fcntl is None:
        yield
        return
    try:
        os.makedirs(os.path.dirname(LOCK_FILE) or ".", mode=0o700, exist_ok=True)
        f = open(LOCK_FILE, "w")
    except OSError:
        yield
        return
    try:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)
        finally:
            f.close()


def _id_num(id_str) -> int:
    """The number at the end of an id (n12 -> 12, s3 -> 3), or 0 when there is none. Of a longer
    run of digits only the last 18 count, which keeps a hand-made id from overflowing int()."""
    m = re.search(r"(\d{1,18})$", str(id_str or ""))
    return int(m.group(1)) if m else 0


# The safe form of an id: letters, digits, _ and - only. Ids go unencoded into API paths and into
# the panel's data-id attributes, and a malicious backup or a hand-edited state can carry one with
# quotes, slashes or brackets. migrate_state, the one place every loaded state passes through,
# reissues an id that does not match as n<N> or s<N>; that is more dependable than escaping at
# every use.
_SAFE_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")     # used with fullmatch

# The panel password is stored as a salted PBKDF2 hash,
# "pbkdf2_sha256$<iterations>$<salt hex>$<hash hex>". A value without that prefix is a plain-text
# password, as typed into state.json by hand: login accepts it and replaces it with its hash.
_PW_SCHEME = "pbkdf2_sha256"
_PW_ITERATIONS = 120000


_PASSWORD_ALPHABET = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def generate_password(length: int = 16) -> str:
    """A random panel password of letters and digits, without the ones that are easily mistaken
    for each other (l, 1, I, o, O, 0): it is read off a screen and typed on a phone, and it never
    starts with a character that a command line would take for an option."""
    return "".join(secrets.choice(_PASSWORD_ALPHABET) for _ in range(length))


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", str(password).encode("utf-8"), salt, _PW_ITERATIONS)
    return f"{_PW_SCHEME}${_PW_ITERATIONS}${salt.hex()}${digest.hex()}"


def password_is_hashed(stored) -> bool:
    return isinstance(stored, str) and stored.startswith(_PW_SCHEME + "$")


def verify_password(stored, candidate) -> bool:
    if not stored:
        return False
    stored, candidate = str(stored), str(candidate)
    if not password_is_hashed(stored):
        return hmac.compare_digest(stored.encode("utf-8"), candidate.encode("utf-8"))
    try:
        _, iterations, salt, digest = stored.split("$")
        rounds = int(iterations)
        if not 1 <= rounds <= 10000000:
            return False
        got = hashlib.pbkdf2_hmac("sha256", candidate.encode("utf-8"), bytes.fromhex(salt), rounds)
    except ValueError:
        return False
    return hmac.compare_digest(got.hex(), digest)


def _as_str(v, default: str = "") -> str:
    return default if v is None else str(v)


def _issue_id(state: dict, counter: str, prefix: str) -> str:
    """The next id from one of the state's counters: "n<N>" for nodes, "s<N>" for subscriptions."""
    state[counter] = state.get(counter, 0) + 1
    return f"{prefix}{state[counter]}"


def _clean_rules(rules) -> list:
    """Rules as a list of dicts with string fields. `node` (the target of policy NODE) is kept
    only when it is a non-empty string id; anything that is not a dict is dropped."""
    out = []
    for r in rules if isinstance(rules, list) else []:
        if not isinstance(r, dict):
            continue
        clean = {"value": _as_str(r.get("value")),
                 "type": _as_str(r.get("type")) or "auto",
                 "policy": _as_str(r.get("policy")) or "PROXY"}
        node = r.get("node")
        if isinstance(node, str) and node.strip():
            clean["node"] = node.strip()
        out.append(clean)
    return out


def _clean_webui(w: dict, repairs: list) -> dict:
    """Panel access settings with a port the server can bind and an address it can listen on.
    A port or an address that cannot be used is replaced, and named in `repairs`."""
    port = w.get("port")
    try:
        port = 0 if isinstance(port, bool) else int(port)
    except (TypeError, ValueError, OverflowError):
        port = 0
    if not 1 <= port <= 65535:
        repairs.append("webui.port: not usable, replaced by 8088")
        port = 8088
    bind = _as_str(w.get("bind")).strip()
    if bind != "localhost":
        try:
            ipaddress.ip_address(bind)
        except ValueError:
            repairs.append("webui.bind: not usable, replaced by 0.0.0.0")
            bind = "0.0.0.0"
    https = w.get("https")
    if not isinstance(https, bool):
        repairs.append("webui.https: not true or false, replaced by false")
        https = False
    return {"port": port, "bind": bind, "password": _as_str(w.get("password")), "https": https}


def _counter(value) -> int:
    """An id counter of a loaded state: a whole number below 10**18, or 0. A larger one would issue
    ids longer than _SAFE_ID_RE allows, which every later load would issue again."""
    n = values.safe_int(value, 0)
    return n if 0 <= n < 10 ** 18 else 0


# The figures a provider sends in the subscription-userinfo header, kept as a subscription's
# "usage": bytes uploaded, downloaded and allowed in total, and the expiry as a Unix time.
USAGE_FIELDS = ("upload", "download", "total", "expire")


def _clean_usage(usage) -> dict:
    """The usage figures that are whole numbers from 0 to below 10**18; {} for anything else."""
    if not isinstance(usage, dict):
        return {}
    return {k: v for k, v in usage.items() if k in USAGE_FIELDS and isinstance(v, int)
            and not isinstance(v, bool) and 0 <= v < 10 ** 18}


# A node of a subscription that the user has edited carries "local_edits": for each edited field,
# the value the subscription gives it (None when it gives none), while the node's own field holds
# the user's value. A refresh gives the refreshed node with the same id the user's values again.
_NOT_EDITABLE = ("id", "sub", "local_edits")
# What a missing field means for the switches the panel's edit dialog always sends, as the
# proxies module renders them; a missing text or list field counts as empty.
_FIELD_DEFAULTS = {"udp": True, "tls": False, "skip_cert_verify": False, "fast_open": False}


def _field_value(node: dict, key: str):
    """The value of a node field for telling whether an edit changed it: a missing or empty one
    is the field's default, so that a dialog that sends every field changes none of them."""
    value = node.get(key)
    if value is None or value == "" or value == []:
        return _FIELD_DEFAULTS.get(key, "")
    return value


def _as_subscribed(node: dict) -> dict:
    """The node as its subscription gave it: each locally edited field with the subscription's
    value, and without the record of the edits."""
    view = {k: v for k, v in node.items() if k != "local_edits"}
    for key, value in (node.get("local_edits") or {}).items():
        if value is None:
            view.pop(key, None)
        else:
            view[key] = value
    return view


def _carry_edits(before: dict, refreshed: dict) -> None:
    """Give `refreshed`, a node from a refresh that keeps the id of `before`, the local edits of
    `before`: each edited field keeps the user's value, and its record takes the subscription's
    value from `refreshed`."""
    record = {}
    for key in before.get("local_edits") or {}:
        record[key] = refreshed.get(key)
        if key in before:
            refreshed[key] = before[key]
        else:
            refreshed.pop(key, None)
    if record:
        refreshed["local_edits"] = record


# The format of state.json that this version writes. A state of an older format is upgraded by
# MIGRATIONS when it is loaded or restored; one of a newer format is refused (NewerStateError).
STATE_VERSION = 2


class NewerStateError(Exception):
    """A state written by a newer exitwarden, in a format this one does not know. Such a state is
    neither used nor rewritten."""


def _drop_mux_setting(state: dict) -> None:
    """Format 1 has the setting mux_enabled, which format 2 does not have."""
    if isinstance(state.get("settings"), dict):
        state["settings"].pop("mux_enabled", None)


# The migrations in order: MIGRATIONS[i] upgrades a state of format i + 1 to format i + 2, in
# place. A migration runs before the state is cleaned, so it cannot rely on the type of any part.
MIGRATIONS = [_drop_mux_setting]


def _upgrade(data: dict) -> None:
    """Run the migrations from the format of `data` up to STATE_VERSION, in place. A state without
    a usable version is taken for format 1."""
    version = max(1, values.safe_int(data.get("version"), 1))
    if version > STATE_VERSION:
        raise NewerStateError(f"The state was written by a newer exitwarden (state format "
                              f"{version}; this version reads formats up to {STATE_VERSION})")
    for migrate in MIGRATIONS[version - 1:]:
        migrate(data)
    data["version"] = STATE_VERSION


def migrate_state(data, repairs: list | None = None) -> dict:
    """A state as read from state.json or a backup, upgraded to STATE_VERSION and brought to the
    shape and value types that the panel, the generator and the services expect.

    The migrations run first. Then a part of the wrong type (nodes, subscriptions, rules,
    settings, webui) is replaced by an empty or default one, an entry that cannot be used is
    dropped or replaced, and everything else is kept. Each such repair goes to `repairs`, one line
    each, when a list is given; a missing part or field is filled in without a note.
    Raises NewerStateError for a state of a newer format, and ValueError when `data` is not an
    object."""
    if not isinstance(data, dict):
        raise ValueError("The top level of the state is not an object")
    if repairs is None:
        repairs = []
    _upgrade(data)
    base = _new_state()
    for key, value in data.items():
        if key in base:
            base[key] = value
        else:
            repairs.append(f"{key}: not part of the state, dropped")
    for key in ("nodes", "subscriptions", "rules"):
        if not isinstance(base[key], list):
            repairs.append(f"{key}: not a list, replaced by an empty one")
            base[key] = []
        # An entry that is not a dict is dropped: n.get(...) on a string or None would raise.
        kept = [entry for entry in base[key] if isinstance(entry, dict)]
        dropped = len(base[key]) - len(kept)
        if dropped:
            repairs.append(f"{key}: {dropped} entr{'y' if dropped == 1 else 'ies'} that are not "
                           "objects dropped")
        base[key] = kept
    # settings and webui are completed with their default fields; one that is not a dict counts as
    # {}. The settings table converts each setting or gives it its default, and drops a key that is
    # not a setting.
    for key in ("settings", "webui"):
        if key in data and not isinstance(data[key], dict):
            repairs.append(f"{key}: not an object, replaced by the defaults")
    _s = data.get("settings")
    base["settings"] = _settings.clean(_s if isinstance(_s, dict) else {}, repairs)
    if not base["settings"]["secret"]:          # the controller client needs a secret
        repairs.append("settings.secret: missing, a new one was made")
        base["settings"]["secret"] = secrets.token_hex(16)
    _w = data.get("webui")
    base["webui"] = _clean_webui({**_new_state()["webui"], **(_w if isinstance(_w, dict) else {})},
                                 repairs)
    # The counters are raised to the highest id in use, so that an id issued after a hand edit
    # or the import of a state without _seq cannot collide with an existing one.
    base["_seq"] = max([_counter(base["_seq"])] + [_id_num(n.get("id")) for n in base["nodes"]])
    base["_subseq"] = max([_counter(base["_subseq"])]
                          + [_id_num(s.get("id")) for s in base["subscriptions"]])
    # A node whose id is missing, invalid or a duplicate is issued a stable id of its own: with
    # duplicates an update would hit the wrong node and a delete would remove several.
    seen_ids: set = set()
    for n in base["nodes"]:
        nid = n.get("id")
        if not nid or not isinstance(nid, str) or nid in seen_ids or not _SAFE_ID_RE.fullmatch(nid):
            n["id"] = _issue_id(base, "_seq", "n")
            repairs.append(f"nodes: id {nid!r:.40} replaced by {n['id']}")
        seen_ids.add(n["id"])
    base["nodes"] = [parser.normalize_node(n) for n in base["nodes"]]
    # The record of local edits is kept only on a node of a subscription, as a dict of fields.
    for n in base["nodes"]:
        if "local_edits" not in n:
            continue
        edits = n.pop("local_edits")
        kept = ({k: v for k, v in edits.items() if isinstance(k, str) and k not in _NOT_EDITABLE}
                if isinstance(edits, dict) and n.get("sub") else {})
        if kept:
            n["local_edits"] = kept
        if not isinstance(edits, dict) or len(kept) != len(edits):
            repairs.append(f"nodes: the record of local edits of {n['id']} not usable, dropped")
    # Subscriptions: missing fields are filled in (a hand-edited state without name, url, count
    # or updated makes `exitwarden sub list` raise KeyError), and a missing, invalid or
    # duplicate id is reissued so that get and delete match exactly one subscription.
    seen_sids: set = set()
    for s in base["subscriptions"]:
        sid = s.get("id")
        if not sid or not isinstance(sid, str) or sid in seen_sids or not _SAFE_ID_RE.fullmatch(sid):
            s["id"] = _issue_id(base, "_subseq", "s")
            repairs.append(f"subscriptions: id {sid!r:.40} replaced by {s['id']}")
        seen_sids.add(s["id"])
        s["name"] = _as_str(s.get("name", "Subscription")) or "Subscription"
        for k in ("url", "updated", "last_error"):
            s[k] = _as_str(s.get(k, ""))
        try:
            s["count"] = max(0, int(s.get("count") or 0))
        except (TypeError, ValueError, OverflowError):
            repairs.append(f"subscriptions: count of {s['id']} not usable, replaced by 0")
            s["count"] = 0
        if "usage" in s:
            stored = s.pop("usage")
            usage = _clean_usage(stored)
            if usage:
                s["usage"] = usage
            if usage != stored:
                repairs.append(f"subscriptions: traffic and expiry of {s['id']} not usable, dropped")
    base["rules"] = _clean_rules(base["rules"])
    try:
        hours = int(base["sub_interval_hours"])
    except (TypeError, ValueError, OverflowError):
        repairs.append("sub_interval_hours: not usable, replaced by 12")
        hours = 12
    base["sub_interval_hours"] = max(1, hours)
    base["active"] = _as_str(base["active"])
    base["auto_select"] = bool(base["auto_select"])
    # When `active` names a node that does not exist (after a hand edit or an import), it
    # falls back to the first node's id, so that it never dangles.
    ids = {n["id"] for n in base["nodes"]}
    if base["active"] not in ids:
        base["active"] = next((n["id"] for n in base["nodes"]), "")
    return base


# The built-in direct rules, written into a fresh state; the user can add and remove rules in the
# panel. They deliberately need no geodata: GEOIP and GEOSITE require geoip.metadb and GeoSite.dat,
# and at first deployment mihomo is not running yet and can only fetch them from GitHub directly.
# Where GitHub is blocked, the config would fail validation and the service would not start.
# Broader direct routing for mainland China (GEOIP,CN) can be added in the panel once deployment
# is complete, when mihomo is running and the download goes through the proxy.
DEFAULT_RULES = [
    {"value": "cn", "policy": "DIRECT", "type": "domain-suffix"},  # .cn domains go direct
]


def _new_state() -> dict:
    settings = _settings.defaults()
    settings["secret"] = secrets.token_hex(16)       # controller secret
    return {
        "version": STATE_VERSION,
        "nodes": [],          # each has a stable id; a subscription's nodes carry sub=<its id>
        "rules": copy.deepcopy(DEFAULT_RULES),
        "subscriptions": [],  # [{id,name,url,updated,count,last_error}, with usage once known]
        "settings": settings,
        "active": "",         # id of the selected node (empty: none, the first node is used)
        "auto_select": False,  # True: the AUTO group (fastest node by periodic test) is the exit
        "sub_interval_hours": 12,   # hours between automatic subscription updates
        "webui": {
            "port": 8088,
            "password": "",   # empty: no login required (the wizard sets one)
            "bind": "0.0.0.0",
            "https": False,   # True: the panel serves HTTPS only, with a self-signed certificate
        },
        "_seq": 0,            # counters for the ids: _seq for nodes, _subseq for subscriptions
        "_subseq": 0,
    }


class Store:
    def __init__(self, path: str = STATE_FILE):
        self.path = path
        self._disk = None              # the file's bytes as this store last read or wrote them
        self.data = self.load()

    # ---------------------------------------------------------------- load and save
    def load(self) -> dict:
        """The state in the file, upgraded and cleaned by migrate_state; a fresh state when there
        is no file.

        A state with parts that cannot be used is repaired: those parts are replaced or dropped,
        a copy of the file as it was is kept next to it, and the repaired state is saved. Only a
        file that is not JSON, or whose top level is not an object, is set aside and replaced by a
        fresh state. A state of a newer format raises NewerStateError and is left as it is."""
        self._disk = None
        if not os.path.exists(self.path):
            return _new_state()        # a fresh install: no file yet is normal, not corruption
        try:
            with open(self.path, "rb") as f:
                raw = f.read()
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):     # a list, string or number
                raise ValueError("The top level of the state file is not an object")
        except (ValueError, OSError) as e:
            # Not JSON, not an object, or unreadable. The file is renamed to a backup, never over
            # an existing .bad, so that the next save does not replace salvageable data with an
            # empty state; the reason is logged, so that a configuration that seems to have
            # vanished can be traced.
            self._backup_corrupt(e)
            return _new_state()
        self._disk = raw
        repairs: list = []
        state = migrate_state(data, repairs)
        if repairs:
            self._save_repaired(state, raw, repairs)
        return state

    def _save_repaired(self, state: dict, raw: bytes, repairs: list) -> None:
        """Keep `raw`, the file as it was loaded, as <file>.before-repair (or .before-repair.N,
        the first name no earlier copy has), then save the repaired state. When the file has
        changed since it was read, someone else has written it, and it is left to them; when the
        copy cannot be written, the file stays as it is."""
        try:
            with open(self.path, "rb") as f:
                if f.read() != raw:
                    return
            kept, i = self.path + ".before-repair", 0
            while True:
                try:
                    fd = os.open(kept, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    break
                except FileExistsError:   # a copy of an earlier repair is never overwritten
                    i += 1
                    kept = f"{self.path}.before-repair.{i}"
            with os.fdopen(fd, "wb") as f:
                f.write(raw)
            self.data = state
            self.save()
        except OSError as e:
            _log.error("The state file %s has parts that cannot be used (%s). They are repaired "
                       "in memory, but the file could not be (%s).",
                       self.path, "; ".join(repairs), e)
            return
        _log.warning("The state file %s had parts that could not be used (%s). They were "
                     "repaired, and the file as it was is kept as %s.",
                     self.path, "; ".join(repairs), kept)

    def _backup_corrupt(self, err: Exception) -> None:
        bak = self.path + ".bad"
        i = 0
        while os.path.exists(bak):     # a later failure never overwrites an earlier backup
            i += 1
            bak = f"{self.path}.bad.{i}"
        try:
            os.replace(self.path, bak)
            _log.error(
                "Cannot read the state file %s (%s: %s). It was renamed to %s as a backup and an "
                "empty state is used. Check whether the backup can be salvaged before changing "
                "anything.",
                self.path, type(err).__name__, err, bak)
        except OSError:
            _log.error("The state file %s is unreadable and could not be backed up (%s: %s)",
                       self.path, type(err).__name__, err)

    def save(self) -> None:
        # state.json holds node passwords and the controller secret in plain text, so the directory
        # and the file are accessible to their owner only (root).
        d = os.path.dirname(self.path) or "."
        # Only the tool's own state directory (or one created here) is tightened to 0700. A state
        # file placed in any other existing directory leaves that directory's mode alone.
        own_dir = not os.path.isdir(d) or os.path.abspath(d) == os.path.abspath(STATE_DIR)
        os.makedirs(d, mode=0o700, exist_ok=True)
        if own_dir:
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass
        tmp = self.path + ".tmp"
        raw = json.dumps(self.data, ensure_ascii=False, indent=2).encode("utf-8")
        # Created with O_CREAT and mode 0600: the file is owner-only from the moment it exists,
        # with no window in which others can read it.
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())          # a power loss must not leave it half written
        os.replace(tmp, self.path)        # atomic: no reader sees a half-written file
        self._disk = raw

    def changed_on_disk(self) -> bool:
        """Whether the state file holds a state other than the one this store last read or wrote:
        another process or request has saved since. False when there is no file."""
        try:
            with open(self.path, "rb") as f:
                return f.read() != self._disk
        except OSError:
            return False

    # ---------------------------------------------------------------- nodes
    def _next_id(self) -> str:
        self.data["_seq"] += 1
        return f"n{self.data['_seq']}"

    def add_node(self, node: dict) -> dict:
        node = parser.normalize_node(node)   # keeps malformed fields (an int name, a str alpn) out
        node["id"] = self._next_id()
        self.data["nodes"].append(node)
        if not self.data.get("active"):
            self.data["active"] = node["id"]
        return node

    def add_nodes(self, nodes: list[dict]) -> list[dict]:
        return [self.add_node(n) for n in nodes]

    def update_node(self, node_id: str, fields: dict) -> dict | None:
        """Change fields of a node. On a node of a subscription, each field whose value changes is
        recorded in its local_edits, with the subscription's value, so that the next refresh keeps
        the change; a field edited back to the subscription's value is a local edit no more."""
        for n in self.data["nodes"]:
            if n["id"] == node_id:
                before = dict(n)
                # id and sub cannot be rewritten through an update: sub ties the node to its
                # subscription, and a changed value would make the node vanish or linger at the
                # next subscription refresh. local_edits is kept by this method alone.
                for k, v in fields.items():
                    if k not in _NOT_EDITABLE:
                        n[k] = v
                norm = parser.normalize_node(n)   # a malformed field would break render or export
                n.clear()
                n.update(norm)
                if n.get("sub"):
                    self._note_local_edits(n, before)
                return n
        return None

    @staticmethod
    def _note_local_edits(node: dict, before: dict) -> None:
        record = dict(before.get("local_edits") or {})
        for key in (set(before) | set(node)) - set(_NOT_EDITABLE):
            if _field_value(before, key) == _field_value(node, key):
                continue
            if key not in record:
                record[key] = before.get(key)
            elif _field_value({key: record[key]}, key) == _field_value(node, key):
                del record[key]
        if record:
            node["local_edits"] = record
        else:
            node.pop("local_edits", None)

    def drop_local_edits(self, node_id: str) -> dict | None:
        """Give a node of a subscription the subscription's values back in every field the user
        has edited. Returns the node, or None when there is no such node."""
        node = self.get_node(node_id)
        if node is None:
            return None
        view = parser.normalize_node(_as_subscribed(node))
        node.clear()
        node.update(view)
        return node

    def delete_node(self, node_id: str) -> bool:
        before = len(self.data["nodes"])
        self.data["nodes"] = [n for n in self.data["nodes"] if n["id"] != node_id]
        if self.data.get("active") == node_id:
            self.data["active"] = self.data["nodes"][0]["id"] if self.data["nodes"] else ""
        return len(self.data["nodes"]) < before

    def get_node(self, node_id: str) -> dict | None:
        return next((n for n in self.data["nodes"] if n["id"] == node_id), None)

    def reorder_nodes(self, order: list[str]) -> None:
        idx = {nid: i for i, nid in enumerate(order)}
        self.data["nodes"].sort(key=lambda n: idx.get(n["id"], 1e9))

    # ---------------------------------------------------------------- subscriptions
    def _next_sub_id(self) -> str:
        self.data["_subseq"] = self.data.get("_subseq", 0) + 1
        return f"s{self.data['_subseq']}"

    def add_subscription(self, name: str, url: str) -> dict:
        sub = {"id": self._next_sub_id(), "name": name.strip() or "Subscription",
               "url": url.strip(), "updated": "", "count": 0, "last_error": ""}
        self.data.setdefault("subscriptions", []).append(sub)
        return sub

    def get_subscription(self, sid: str) -> dict | None:
        return next((s for s in self.data.get("subscriptions", []) if s["id"] == sid), None)

    def delete_subscription(self, sid: str, remove_nodes: bool = True) -> bool:
        subs = self.data.get("subscriptions", [])
        if not any(s["id"] == sid for s in subs):
            return False
        self.data["subscriptions"] = [s for s in subs if s["id"] != sid]
        if remove_nodes:
            keep = [n for n in self.data["nodes"] if n.get("sub") != sid]
            self.data["nodes"] = keep
            if self.data.get("active") and not self.get_node(self.data["active"]):
                self.data["active"] = keep[0]["id"] if keep else ""
        else:
            for n in self.data["nodes"]:
                if n.get("sub") == sid:
                    n.pop("sub", None)
                    n.pop("local_edits", None)     # the node is the user's own as it is
        return True

    def set_subscription_nodes(self, sid: str, nodes: list[dict], usage: dict | None = None) -> int:
        """Replaces the subscription's nodes with the parsed ones, keeping the selected node where
        possible, and a node's local edits where it keeps its id. `usage`, when given, holds the
        traffic and expiry figures that came with them ({} when none did)."""
        sub = self.get_subscription(sid)
        if not sub:
            return 0
        # The selected node is remembered by name, server and port together, because a provider
        # may rename a node or reuse its name.
        active_node = self.active_node()
        active_key = None
        if active_node and active_node.get("sub") == sid:
            seen = _as_subscribed(active_node)
            active_key = (seen.get("name"), seen.get("server"), seen.get("port"))
        # The subscription's nodes are replaced as a block, at the list position the block has.
        # A node that is still offered keeps its id, because chained exits, per-node rules and the
        # current-exit marker refer to nodes by id. Matching goes from exact to loose: same name,
        # server, port and type; then same server, port and type (the node was renamed); then same
        # name and type (it moved to another server). The loose passes match only when exactly one
        # old and one new node share the key. A node of the state is compared as the subscription
        # gave it, without the user's edits, and a node that keeps its id keeps those edits.
        current = self.data["nodes"]
        first = next((i for i, n in enumerate(current) if n.get("sub") == sid), None)
        free = [(_as_subscribed(n), n) for n in current if n.get("sub") == sid]
        kept = [n for n in current if n.get("sub") != sid]
        added = []
        for nd in nodes:
            nd = parser.normalize_node(nd)
            for field in ("id", "local_edits"):
                nd.pop(field, None)
            nd["sub"] = sid
            added.append(nd)

        def reuse_ids(key, unique: bool) -> None:
            for nd in added:
                if "id" in nd:
                    continue
                k = key(nd)
                old = [pair for pair in free if key(pair[0]) == k]
                if not old:
                    continue
                if unique and (len(old) > 1 or sum(1 for x in added if "id" not in x and key(x) == k) > 1):
                    continue
                nd["id"] = old[0][1]["id"]
                _carry_edits(old[0][1], nd)
                free[:] = [pair for pair in free if pair is not old[0]]

        reuse_ids(lambda n: (n.get("name"), n.get("server"), n.get("port"), n.get("type")), False)
        reuse_ids(lambda n: (n.get("server"), n.get("port"), n.get("type")), True)
        reuse_ids(lambda n: (n.get("name"), n.get("type")), True)
        for nd in added:
            if "id" not in nd:
                nd["id"] = self._next_id()
        at = len(kept) if first is None else first
        self.data["nodes"] = kept[:at] + added + kept[at:]
        if not self.data.get("active") and added:
            self.data["active"] = added[0]["id"]
        # Restoring `active`: first a node with the same name, server and port, then one with the
        # same name, then the subscription's first node.
        if active_key and not any(n["id"] == self.data.get("active") for n in added):
            match = next((n for n in added if (n.get("name"), n.get("server"), n.get("port")) == active_key), None) \
                or next((n for n in added if n.get("name") == active_key[0]), None)
            self.data["active"] = (match or (added[0] if added else {})).get("id", self.data.get("active", ""))
        if self.data.get("active") and not self.get_node(self.data["active"]):
            self.data["active"] = self.data["nodes"][0]["id"] if self.data["nodes"] else ""
        sub["updated"] = time.strftime("%Y-%m-%d %H:%M")
        sub["count"] = len(added)
        sub["last_error"] = ""            # success clears the recorded failure
        if usage is not None:
            self._set_usage(sub, usage, keep=False)
        return len(added)

    @staticmethod
    def _set_usage(sub: dict, usage: dict, keep: bool) -> None:
        """Store the traffic and expiry figures of a fetch. With `keep`, a fetch that brought none
        leaves the figures stored before."""
        clean = _clean_usage(usage)
        if clean:
            sub["usage"] = clean
        elif not keep:
            sub.pop("usage", None)

    def mark_subscription_error(self, sid: str, msg: str, usage: dict | None = None) -> bool:
        """Records why the subscription's most recent update failed (set_subscription_nodes clears
        it on success), so that the subscription card in the panel shows why nothing was updated
        instead of the failure passing silently. Traffic and expiry figures that came with the
        failed update, such as those of an account that has run out, are stored as well."""
        sub = self.get_subscription(sid)
        if not sub:
            return False
        sub["last_error"] = (msg or "")[:200]
        sub["updated"] = time.strftime("%Y-%m-%d %H:%M")
        if usage:
            self._set_usage(sub, usage, keep=True)
        return True

    # ---------------------------------------------------------------- rules and settings
    def set_rules(self, rules: list[dict]) -> None:
        # Only dict entries are stored, so that every reader of the rules can call r.get(...).
        # `node` (the target of a per-node rule) must be a non-empty string id; any other value is
        # dropped, which leaves the rule to its policy at render.
        self.data["rules"] = _clean_rules(rules)

    # The setting keys a caller may write: every setting of the table except secret, which is
    # never overwritten from outside. The guarantee sits in store so that the CLI, the wizard and
    # any other writer inherit it; the panel and `exitwarden settings` validate each value with
    # the table before they hand it in.
    _ALLOWED_SETTING_KEYS = set(_settings.names()) - set(_settings.HIDDEN)

    def set_settings(self, settings: dict) -> None:
        clean = {k: v for k, v in dict(settings).items() if k in self._ALLOWED_SETTING_KEYS}
        self.data["settings"].update(clean)

    def restore_default_settings(self) -> dict:
        """Restores the settings to their defaults, including the rule presets (`presets`) and the
        fallback policy (`final`), which are stored among them.

        The controller secret is kept on purpose. Resetting it would leave the running mihomo and
        the panel with different secrets, so that live switching, latency tests and traffic
        figures all fail until the next apply restarts mihomo, and rotating it adds no security
        to a restore of defaults.
        Nodes, subscriptions, routing rules and panel access (port, address, password) are not
        touched: they are not on the settings page, and clearing them would destroy the user's
        configuration or lock the user out of the panel. The caller must save() afterwards, and
        apply for the change to take effect."""
        secret = self.data.get("settings", {}).get("secret")
        fresh = _settings.defaults()
        fresh["secret"] = secret if isinstance(secret, str) and secret else secrets.token_hex(16)
        self.data["settings"] = fresh
        return fresh

    def set_active(self, node_id: str) -> None:
        self.data["active"] = node_id
        self.data["auto_select"] = False

    def set_auto_select(self, on: bool = True) -> None:
        """Make the AUTO group (the fastest node by periodic test) the exit instead of one fixed
        node. `active` keeps the last fixed node, which becomes the exit again when this is off."""
        self.data["auto_select"] = bool(on)

    # ---------------------------------------------------------------- rendering
    def active_node(self) -> dict | None:
        nid = self.data.get("active")
        # `active` may name a node that does not exist (a hand-edited or imported state). The
        # first node stands in, as it does at the head of the rendered node list; None would make
        # status report that no exit is selected.
        node = self.get_node(nid) if nid else None
        return node or (self.data["nodes"][0] if self.data["nodes"] else None)

    def nodes_active_first(self) -> list[dict]:
        """The nodes with the selected one first, making it the default of the PROXY selector."""
        nodes = list(self.data["nodes"])
        act = self.data.get("active")
        if act:
            nodes.sort(key=lambda n: 0 if n["id"] == act else 1)
        return nodes

    def auto_first(self) -> bool:
        """Whether the rendered PROXY selector defaults to the AUTO group."""
        return bool(self.data.get("auto_select"))

    def render_config(self) -> str:
        return config_gen.render(
            self.nodes_active_first(), self.data["rules"], self.data["settings"],
            auto_first=self.auto_first())

