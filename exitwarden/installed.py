"""What exitwarden has installed on this host, recorded in installed.json in the state directory,
so that uninstalling takes away what exitwarden put there and nothing that was there before.

The record matters for what a name does not tell apart: the mihomo binary, mihomo's directory and
mihomo's unit may be the user's own or another tool's, so they count as exitwarden's only when
exitwarden created them. A unit of another tool that exitwarden replaced is recorded with the
backup it made and with whether that unit was enabled and running, so that uninstalling can put it
back as it was. Everything named after exitwarden (its units, its files in /etc, its installation
directory) is its own wherever it is.
The record also holds the version of exitwarden that deployed last, which tells the installer of a
newer version that the services run older code.
"""

from __future__ import annotations

import json
import os

from .log import get_logger

_log = get_logger("installed")


def record_file() -> str:
    from .store import STATE_DIR
    return os.path.join(STATE_DIR, "installed.json")


def load() -> dict:
    """The record: {"created": [paths], "replaced": {path: {"backup", "enabled", "active"}},
    "version": str}, each part empty when nothing is recorded."""
    try:
        with open(record_file(), encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    created = data.get("created")
    replaced = data.get("replaced")
    return {"created": [p for p in created if isinstance(p, str)] if isinstance(created, list) else [],
            "replaced": {p: r for p, r in replaced.items() if isinstance(p, str) and isinstance(r, dict)}
            if isinstance(replaced, dict) else {},
            "version": data.get("version") if isinstance(data.get("version"), str) else ""}


def _save(record: dict, what: str) -> None:
    """Write the record. When it cannot be written the deployment goes on, and the log says
    `what` could not be recorded: uninstalling then leaves that thing in place."""
    path = record_file()
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(record, f, indent=2)
        os.replace(tmp, path)
    except OSError as e:
        _log.warning("Could not record %s in %s: %s", what, path, e)


def creating(path: str) -> None:
    """Note, before exitwarden creates `path`, that it is exitwarden's: when nothing is at `path`
    yet. Something that is already there is left out of the record, unless exitwarden created it
    earlier."""
    if os.path.lexists(path):
        return
    record = load()
    if path not in record["created"]:
        record["created"].append(path)
        _save(record, f"that exitwarden created {path}")


def taking_over(path: str) -> None:
    """Note that the file at `path`, another tool's, becomes exitwarden's without a backup: when
    uninstalling, exitwarden removes it like a file it created."""
    record = load()
    record["replaced"].pop(path, None)
    if path not in record["created"]:
        record["created"].append(path)
    _save(record, f"that exitwarden took over {path}")


def replacing(path: str, backup: str, enabled: bool, active: bool) -> None:
    """Note that exitwarden replaces the file at `path`, kept as `backup`, and whether the unit it
    defines was enabled and running."""
    record = load()
    if path in record["created"] or path in record["replaced"]:
        return
    record["replaced"][path] = {"backup": backup, "enabled": bool(enabled), "active": bool(active)}
    _save(record, f"that exitwarden replaced {path}")


def created(path: str) -> bool:
    return path in load()["created"]


def replaced(path: str) -> dict | None:
    """What was recorded about the file at `path` that exitwarden replaced, or None."""
    return load()["replaced"].get(path)


def forget(path: str) -> None:
    """Take `path` out of the record, once uninstalling has removed it or put the original back."""
    record = load()
    if path in record["created"] or path in record["replaced"]:
        record["created"] = [p for p in record["created"] if p != path]
        record["replaced"].pop(path, None)
        _save(record, f"that {path} is no longer exitwarden's")


def deployed_version() -> str:
    """The version of exitwarden that deployed last; "" when none is recorded."""
    return load()["version"]


def set_deployed_version(version: str) -> None:
    record = load()
    record["version"] = version
    _save(record, f"the deployed version {version}")
