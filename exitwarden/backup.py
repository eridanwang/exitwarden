"""Backup and restore of the state, and taking over the state of a pi-hy2 installation."""

from __future__ import annotations

import copy
import json
import os
import secrets
import shutil

from . import paths


def backup_state(path: str | None = None) -> dict:
    """The complete state: nodes, subscriptions, rules, settings and panel access. It holds node
    passwords and the controller secret in plain text, so a backup has to be kept safe."""
    from .store import Store
    return Store(path).data if path else Store().data


def _replace_state(data, path: str | None, kind: str,
                   backup_access: bool = False) -> tuple[dict | None, str]:
    """Put `data` in place of the state. Returns (the state as it is stored, "") or
    (None, the reason it was refused); `kind` says what the data was expected to be.
    restore_state describes what is checked and what stays from the current state. With
    `backup_access`, the panel access of `data` is kept when it has a password, and the current
    one only otherwise."""
    from .store import (NewerStateError, Store, state_lock, migrate_state, hash_password,
                        password_is_hashed)
    if isinstance(data, dict) and isinstance(data.get("state"), dict) and "nodes" not in data:
        data = data["state"]
    if not isinstance(data, dict):
        return None, f"Not {kind}: the content is not a JSON object"
    if not isinstance(data.get("nodes"), list) or not isinstance(data.get("settings"), dict):
        return None, f"Not {kind}: it has no node list and settings"
    try:
        migrated = migrate_state(copy.deepcopy(data))
    except NewerStateError as e:
        return None, str(e)
    except (ValueError, TypeError, AttributeError) as e:
        return None, f"The content cannot be used as {kind}: {e}"
    with state_lock():
        store = Store(path) if path else Store()
        keep_host_access = not (backup_access and migrated["webui"].get("password"))
        if store.data["webui"].get("password") and keep_host_access:
            migrated["webui"] = dict(store.data["webui"])
        password = migrated["webui"].get("password")
        if password and not password_is_hashed(password):
            migrated["webui"]["password"] = hash_password(password)
        secret = store.data["settings"].get("secret")
        if secret:
            migrated["settings"]["secret"] = secret
        if os.path.exists(store.path):
            shutil.copy2(store.path, store.path + ".pre-restore")
        store.data = migrated
        store.save()
    return migrated, ""


def restore_state(data, path: str | None = None) -> tuple[bool, str]:
    """Replace the state with a backup. Returns (ok, message); `path` selects another state file
    (used by the tests), the default is the live state.json.

    The backup is the state object, or the `/api/backup` response that carries it under "state".
    It is accepted only if it has a node list and settings and passes the same upgrade and
    clean-up as a normal load; anything else, a backup written by a newer exitwarden included, is
    refused and the state stays as it is.
    Two things are kept from the current state: panel access (port, address, password) whenever a
    password is set, so a restore can neither lock the panel nor open it; and the controller
    secret, which the running mihomo was started with. A panel password that the backup holds as
    plain text is stored as a hash. The state file as it was before is copied to
    `<state file>.pre-restore`."""
    state, why = _replace_state(data, path, "an exitwarden backup")
    if state is None:
        return False, why
    return True, (f"State restored: nodes {len(state.get('nodes', []))}, "
                  f"subscriptions {len(state.get('subscriptions', []))}, "
                  f"rules {len(state.get('rules', []))}")


def restore_for_install(data, path: str | None = None) -> tuple[bool, str, str]:
    """Replace the state with a backup for `exitwarden install --from-backup`, which recreates a
    deployment: the panel access (port, address, password) of the backup is kept when it has a
    password; otherwise the current one when that has a password; otherwise a password is
    generated. Everything else is as in restore_state. Returns (ok, message, the generated
    password or "")."""
    from .store import Store, hash_password, state_lock
    state, why = _replace_state(data, path, "an exitwarden backup", backup_access=True)
    if state is None:
        return False, why, ""
    generated = ""
    if not state["webui"].get("password"):
        generated = secrets.token_urlsafe(12)
        with state_lock():
            store = Store(path) if path else Store()
            store.data["webui"]["password"] = hash_password(generated)
            store.save()
    return True, (f"State restored: nodes {len(state.get('nodes', []))}, "
                  f"subscriptions {len(state.get('subscriptions', []))}, "
                  f"rules {len(state.get('rules', []))}"), generated


def pihy2_units() -> list:
    """The units of a pi-hy2 installation on this host, by name; [] when it is not installed."""
    return [os.path.basename(p) for p in paths.PIHY2_UNITS if os.path.exists(p)]


def pihy2_conflict() -> str:
    """What stands in the way of deploying while pi-hy2 is installed on this host; "" when it is
    not installed."""
    units = pihy2_units()
    if not units:
        return ""
    return ("pi-hy2 is installed on this host (" + ", ".join(units) + "). It manages the same "
            "mihomo service, so only one of the two can be deployed. Remove it first with "
            "`pihy2 uninstall`; without --purge its state file stays and can be imported.")


def import_pihy2(source: str | None = None, path: str | None = None) -> tuple[bool, str]:
    """Make the state of a pi-hy2 installation the state of exitwarden: its nodes, subscriptions,
    rules and settings. Returns (ok, message). `source` is the pi-hy2 state file, PIHY2_STATE by
    default, and is only read; `path` selects another exitwarden state file (used by the tests).

    The file is checked and stored the way restore_state does it for a backup, including what
    stays from the current state: panel access when a panel password is set here, and the
    controller secret."""
    source = source or paths.PIHY2_STATE
    kind = "a pi-hy2 state file"
    try:
        with open(source, "r", encoding="utf-8") as f:
            data = json.load(f)
    except OSError as e:
        return False, f"Cannot read {source}: {e.strerror or e}"
    except ValueError as e:
        return False, f"{source} is not {kind}: {e}"
    state, why = _replace_state(data, path, kind)
    if state is None:
        return False, f"{source}: {why}"
    return True, (f"State imported from {source}: nodes {len(state.get('nodes', []))}, "
                  f"subscriptions {len(state.get('subscriptions', []))}, "
                  f"rules {len(state.get('rules', []))}")
